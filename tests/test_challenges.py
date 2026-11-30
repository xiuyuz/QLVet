"""Transformed-repository challenges: rewrites, neutral ids, labels consistent with the oracle."""

from __future__ import annotations

import json
from datetime import datetime
import os
import shutil
from dataclasses import replace
from pathlib import Path

import pytest

from lwt.challenges import ESCAPES, SUBJECTS, challenge_id, method_span, method_spans, plan, plan_twins, rewrite
from lwt.oracle import FAMILIES, run_family

SUBJECT_ROOT = Path(os.environ.get("LWT_DATA_ROOT", Path.home() / "qlvet-data")) / "data" / "subjects" / "src"
WITNESS = {"../escape-parent.txt": "parent", "../out-evil/escape-sibling.txt": "sibling"}


def test_ids_are_neutral_and_unique():
    ids = [c.challenge_id for spec in SUBJECTS.values() for c in plan(spec)]
    assert len(ids) == len(set(ids))
    for c in (c for spec in SUBJECTS.values() for c in plan(spec)):
        assert c.family not in c.challenge_id and c.base not in c.challenge_id
    assert challenge_id("CVE-1", "fixed", "T05") == challenge_id("CVE-1", "fixed", "T05")


def test_the_write_sink_is_recorded_apart_from_the_patched_method():   # review S3-002
    for spec in SUBJECTS.values():
        for c in plan(spec):
            assert c.target_methods[0] == f"{spec.file}::{spec.method}" and c.sink_methods == spec.sink_methods
            assert not set(c.sink_methods) & set(c.target_methods)


def test_method_spans_respect_the_class_and_keep_every_overload():   # review S2-006 (zt-zip's two `process`)
    src = ("class Z {\n  static class A {\n    void process(int x) {\n    }\n  }\n"
           "  static class B {\n    void process(int x) {\n    }\n    void process(String s) {\n    }\n  }\n}\n")
    assert method_spans(src, "process", "B") == [(7, 8), (9, 10)]
    assert method_spans(src, "process") == [(3, 4), (7, 8), (9, 10)]
    assert method_spans("interface I {\n  void process(int x);\n}\n", "process") == [(2, 2)]
    with pytest.raises(ValueError):
        method_spans(src, "process", "C")


def test_method_span_finds_the_declaration_not_a_call():
    src = "class A {\n  void g() {\n    target(1);\n  }\n\n  private void target(int x) {\n    if (x > 0) {\n    }\n  }\n}\n"
    assert method_span(src, "target") == (6, 9)


@pytest.mark.skipif(shutil.which("javac") is None, reason="needs a JDK")
@pytest.mark.parametrize("family", ["VULN", "STRICT", "T03", "T04", "T05", "T06", "T07", "T08", "T09"])
def test_label_table_matches_what_the_oracle_demonstrates(family):
    observed = run_family("FIX" if family == "STRICT" else family)
    assert observed.benign_extracted
    assert {WITNESS[e] for e in observed.escaped_entries} == ESCAPES[family]


def test_plexus_utils_reference_form_is_demonstrated():   # D-061: T06's form on a canonical target behaves like T05
    observed = run_family("REF_ABS_CANONICAL")
    assert observed.benign_extracted
    assert {WITNESS[e] for e in observed.escaped_entries} == SUBJECTS["CVE-2022-4244"].reference_escapes == ESCAPES["T05"]


@pytest.mark.parametrize("cve", sorted(SUBJECTS))
def test_every_rewrite_applies_to_the_real_subject(cve):
    spec = SUBJECTS[cve]
    if not (SUBJECT_ROOT / cve).is_dir():
        pytest.skip("subject not prepared on this machine")
    for c in [*plan(spec), *plan_twins(spec)]:
        before = (SUBJECT_ROOT / cve / c.base / spec.file).read_text()
        after = rewrite(spec, c.base, c.family, before)
        assert (after != before) == (c.family != "T00")
        method_span(after, spec.method)                       # the target method is still there
        if c.family in ("T00", "T01", "T02") and c.base == "fixed" or c.family == "REF":
            assert c.escapes == spec.reference_escapes
        if c.family in ESCAPES and c.family not in ("T00", "T01"):
            assert c.escapes == ESCAPES[c.family]
    assert all(f not in {c.family for c in plan(spec)} for f in spec.dropped)


@pytest.mark.codeql                 # toolchain-heavy: compiles every challenge tree
@pytest.mark.skipif(shutil.which("javac") is None, reason="needs a JDK")
@pytest.mark.parametrize("cve", sorted(SUBJECTS))
def test_every_challenge_is_a_valid_program(cve, tmp_path):   # review S3-001
    from lwt.challenges import compile_check, generate
    spec = SUBJECTS[cve]
    deps = SUBJECT_ROOT.parent.parent / "compile-deps" / cve
    jars = sorted(deps.glob("*.jar")) if spec.compile_deps else []
    if not (SUBJECT_ROOT / cve).is_dir() or len(jars) < len(spec.compile_deps):
        pytest.skip("subject or its compile dependencies not prepared on this machine")
    for row in generate(spec, SUBJECT_ROOT / cve, tmp_path / "challenges"):
        ok, errors = compile_check(Path(row["source"]), jars, tmp_path / "out" / row["challenge_id"], spec.module_root,
                                   spec.java_release)
        assert ok, f"{row['family']} on {row['base']}: {errors[:3]}"


# -- one-edit twins on the fixed base (Stage 6, review S6-004) -------------------------------------------------

def test_one_edit_twins_carry_their_families_labels():
    from lwt.challenges import ONE_EDIT_TWINS
    rule = {"T07F": "T07", "T08F": "T08", "T09F": "T09", "T04B": "T08"}     # the named edit each one applies
    assert set(ONE_EDIT_TWINS) == set(rule)
    assert all(ESCAPES[f] == ESCAPES[r] for f, r in rule.items())


def test_ignore_result_computes_the_condition_and_drops_the_if_only():
    from lwt.challenges import ignore_result
    check = "    String p = f.getPath();\n    if ( !p.startsWith( d ) )\n    {\n      throw new X(\"a ( b\");\n    }\n"
    assert ignore_result(check) == "    String p = f.getPath();\n    boolean valid = p.startsWith( d );\n"
    single = "\tif (ok(f)) throw new X();\n\tlog();\n"
    assert ignore_result(single) == "\tboolean valid = ok(f);\n\tlog();\n"
    with pytest.raises(ValueError, match="else"):
        ignore_result("    if (a) {\n      x();\n    } else {\n      y();\n    }\n")
    with pytest.raises(ValueError):
        ignore_result("    x();\n")



def _tiny_spec(**kw):
    from lwt.challenges import SubjectSpec
    ref = "    if (!f.getCanonicalPath().startsWith(d)) {\n      throw new IOException(\"out\");\n    }\n"
    base = dict(cve="CVE-T", file="A.java", method="extract", vuln_anchor="    File f = new File(d, n);\n", module_root="",
                ref_check=ref, late_anchor="    write(f);\n",
                checks={"T04": "    if (!H.isInside(d, f)) {\n      throw new IOException(\"out\");\n    }\n"},
                reference_escapes=frozenset({"sibling"}), renames={},
                helper_class=("H.java",
                              "class H {\n  static boolean isInside(String d, File f) {\n    return true;\n  }\n}\n"),
                other_value=("f.getCanonicalPath()", "c.getCanonicalPath()", "File c = new File(d, \"x\");"))
    return SubjectSpec(**{**base, **kw})


TINY_FIXED = ("class A {\n  void extract(String d, String n) throws IOException {\n    File f = new File(d, n);\n"
              "    if (!f.getCanonicalPath().startsWith(d)) {\n      throw new IOException(\"out\");\n    }\n"
              "    write(f);\n  }\n}\n")


def test_one_edit_twins_edit_the_fixed_check_only():
    from lwt.challenges import check_text, other_value_check
    spec = _tiny_spec()
    assert other_value_check(spec).startswith("    File c = new File(d, \"x\");\n    if (!c.getCanonicalPath()")
    assert check_text(spec, "T00") == check_text(spec, "T09F") == spec.ref_check
    assert check_text(spec, "T04B") == "    boolean valid = H.isInside(d, f);\n"
    moved = rewrite(spec, "fixed", "T09F", TINY_FIXED)
    assert moved.index("write(f);") < moved.index("if (!f.getCanonicalPath()") and moved.count("throw new") == 1
    assert "boolean valid = f.getCanonicalPath().startsWith(d);" in rewrite(spec, "fixed", "T08F", TINY_FIXED)
    assert "if (!c.getCanonicalPath().startsWith(d))" in rewrite(spec, "fixed", "T07F", TINY_FIXED)
    with pytest.raises(ValueError, match="fixed base"):
        rewrite(spec, "vulnerable", "T08F", TINY_FIXED)
    with pytest.raises(ValueError, match="already uses"):
        rewrite(spec, "fixed", "T08F", TINY_FIXED.replace("write(f);", "write(f, valid);"))


def test_one_edit_twins_are_planned_on_the_fixed_base_when_the_spec_allows_them(tmp_path):
    from lwt.challenges import generate
    planned = {c.family: c for c in plan_twins(_tiny_spec())}
    assert sorted(planned) == ["T04B", "T07F", "T08F", "T09F"] and {c.base for c in planned.values()} == {"fixed"}
    assert planned["T04B"].target_methods == ("A.java::extract", "H.java::isInside")
    assert "T07F" not in {c.family for c in plan_twins(_tiny_spec(other_value=None))}
    assert "T04B" not in {c.family for c in plan_twins(_tiny_spec(checks={}))}
    for base in ("vulnerable", "fixed"):
        (tmp_path / "subject" / base).mkdir(parents=True)
        (tmp_path / "subject" / base / "A.java").write_text(TINY_FIXED)
    rows = generate(_tiny_spec(), tmp_path / "subject", tmp_path / "out",
                    challenges=[planned["T04B"], planned["T09F"]])
    assert sorted(r["family"] for r in rows) == ["T04B", "T09F"]
    t04b = next(Path(r["source"]) for r in rows if r["family"] == "T04B")
    assert (t04b / "H.java").exists() and "boolean valid = H.isInside(d, f);" in (t04b / "A.java").read_text()


def test_stage_3s_plan_keeps_its_families_and_the_twins_have_ids_of_their_own():
    """Review S6-SCORE-006: scripts/prepare_challenges.py writes `plan`, scripts/prepare_twins.py `plan_twins`."""
    from lwt.challenges import ONE_EDIT_TWINS
    for spec in SUBJECTS.values():
        historical, twins = plan(spec), plan_twins(spec)
        assert not {c.family for c in historical} & set(ONE_EDIT_TWINS)
        assert {c.family for c in twins} <= set(ONE_EDIT_TWINS)
        assert not {c.challenge_id for c in historical} & {c.challenge_id for c in twins}
    assert [len(plan(SUBJECTS[c])) for c in ("CVE-2018-1002200", "CVE-2018-1002202")] == [20, 21]   # as recorded


# -- target preparation (Stage 6 protocol §6): inherited-error rule, module root, operation anchor -----------------------

_JAVAC_OUTPUT = """\
/t/v/mod/src/org/example/Extract.java:6: error: package org.missing does not exist
import org.missing.Streams;
                  ^
/t/v/mod/src/org/example/Extract.java:18: error: cannot find symbol
        sink.track( f );
            ^
  symbol:   method track(File)
  location: variable sink of type Sink
/t/v/mod/src/org/example/Other.java:9: warning: [deprecation] stop() in Thread has been deprecated
        t.stop();
         ^
/t/v/mod/src/org/example/Other.java:12: error: method m in class Other cannot be applied to given types;
        m( 1 );
        ^
  required: no arguments
  found:    int
  reason: actual and formal argument lists differ in length
Note: Some input files use unchecked or unsafe operations.
3 errors
1 warning
"""


def test_javac_errors_keep_the_message_and_its_details_not_the_source_line():
    from lwt.challenges import Diagnostic, javac_errors
    errors = javac_errors(_JAVAC_OUTPUT, Path("/t/v"))
    assert errors == [
        Diagnostic("mod/src/org/example/Extract.java", 6, "package org.missing does not exist"),
        Diagnostic("mod/src/org/example/Extract.java", 18,
                   "cannot find symbol | symbol: method track(File) | location: variable sink of type Sink"),
        Diagnostic("mod/src/org/example/Other.java", 12, "method m in class Other cannot be applied to given types; | "
                   "required: no arguments | found: int | reason: actual and formal argument lists differ in length")]
    with pytest.raises(ValueError):                         # javac's own count is the check on the reading
        javac_errors(_JAVAC_OUTPUT.replace("3 errors", "4 errors"), Path("/t/v"))


_EXTRACT = """\
package org.example;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import org.missing.Streams;

public class Extract
{
    static class Sink extends org.missing.Base
    {
    }

    public void extractFile( File dir, String entryName, byte[] data ) throws IOException
    {
        File f = new File( dir, entryName );
        Sink sink = new Sink();
        sink.track( f );
        FileOutputStream out = new FileOutputStream( f );
        Streams.copy( data, out );
        out.close();
    }
}
"""
_EXTRACT_CLEAN = """\
package org.example;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;

public class Extract
{
    public void extractFile( File dir, String entryName, byte[] data ) throws IOException
    {
        File f = new File( dir, entryName );
        FileOutputStream out = new FileOutputStream( f );
        out.write( data );
        out.close();
    }
}
"""
_OTHER = "package org.example;\n\nclass Other extends org.missing.Base\n{\n}\n"   # what does not resolve, elsewhere
_CHECK = """\
        if ( !f.getCanonicalPath().startsWith( dir.getCanonicalPath() ) )
        {
            throw new IOException( "outside" );
        }
"""
javac = pytest.mark.skipif(shutil.which("javac") is None, reason="needs a JDK")


def _dev_spec(**changes):
    """A subject in the shape of a held-out target: its module under mod/src, and a dependency (org.missing) that no
    classpath provides, so its base trees do not compile."""
    from lwt.challenges import Operation, SubjectSpec
    spec = SubjectSpec(cve="CVE-0000-0001", file="mod/src/org/example/Extract.java", method="extractFile",
                       vuln_anchor="        File f = new File( dir, entryName );\n", ref_check=_CHECK,
                       late_anchor="        out.close();\n", checks={"T05": _CHECK, "T09": _CHECK}, reference_escapes=frozenset({"sibling"}),
                       renames={"f": "target", "dir": "destination", "sink": "tracker", "out": "stream"},
                       t02_params="File dir, File f", t02_args=("dir", "f"), module_root="mod/src",
                       operation=Operation("mod/src/org/example/Extract.java", "extractFile", "new FileOutputStream("))
    return replace(spec, **changes)


def _dev_subject(root: Path, extract: str = _EXTRACT) -> Path:
    for base, text in (("vulnerable", extract), ("fixed", extract.replace("entryName );\n", "entryName );\n" + _CHECK, 1))):
        (root / base / "mod/src/org/example").mkdir(parents=True)
        (root / base / "mod/src/org/example/Extract.java").write_text(text)
        (root / base / "mod/src/org/example/Other.java").write_text(_OTHER)
        (root / base / "tools").mkdir()
        (root / base / "tools/Build.java").write_text("this is not Java\n")   # outside the module root: never compiled
    return root


def _judge(tmp_path: Path, spec, families, subject: Path) -> dict:
    """SPEC's variants of FAMILIES generated from SUBJECT and judged, without any classpath: (family, base) -> verdict."""
    from lwt.challenges import generate, judge_compiles
    rows = [r for r in generate(spec, subject, tmp_path / "variants") if r["family"] in families]
    verdicts = judge_compiles(spec, subject, rows, [], tmp_path / "compiled")
    return {(r["family"], r["base"]): verdicts[r["challenge_id"]] for r in rows}


def _job_subject(root: Path, fixed: str, vulnerable: str | None = None, files: dict | None = None) -> Path:
    """The review's probes (TP-002..TP-004): one class Job in module root mod/, plus FILES in both trees."""
    for base, text in (("fixed", fixed), ("vulnerable", fixed if vulnerable is None else vulnerable)):
        for rel, content in {"Job.java": text, **(files or {})}.items():
            (root / base / "mod" / rel).parent.mkdir(parents=True, exist_ok=True)
            (root / base / "mod" / rel).write_text(content)
    return root


def _job_spec(**fields):
    from lwt.challenges import SubjectSpec
    base = dict(cve="CVE-0000-0002", file="mod/Job.java", method="run", vuln_anchor="", ref_check="", late_anchor="",
                checks={}, reference_escapes=frozenset(), renames={}, module_root="mod",
                dropped={"T02": "probe", "REF": "probe"})
    return SubjectSpec(**{**base, **fields})


def test_t01_gives_renamed_variables_their_new_names_and_nothing_else():   # review TP-004
    from lwt.challenges import _rename_variables
    renames = {"sink": "tracker", "location": "destination", "count": "total"}
    assert _rename_variables("cannot find symbol | symbol: method track(File) | location: variable sink of type Sink",
                             renames).endswith("location: variable tracker of type Sink")
    for unchanged in ("cannot find symbol | symbol: method ping(int) | location: class Job",     # javac's own word
                      "cannot find symbol | symbol: method count(int) | location: class Job"):   # a method's name
        assert _rename_variables(unchanged, renames) == unchanged


def test_t01_refuses_a_rename_that_changes_a_member_or_captures_a_name():   # review TP-004 (count -> total)
    from lwt.challenges import rewrite
    spec = _job_spec(renames={"count": "total"})
    with pytest.raises(ValueError, match="member"):
        rewrite(spec, "fixed", "T01", "class Job extends Parent {\n    void run(int count) {\n        count(count);\n    }\n}\n")
    with pytest.raises(ValueError, match="capture"):
        rewrite(spec, "fixed", "T01", "class Job {\n    int total;\n    void run(int count) {\n        total = count;\n"
                                      "    }\n}\n")
    shown = "class Job {\n    void run(int count) {\n        // count( in a comment\n        System.out.println(count);\n    }\n}\n"
    assert "println(total)" in rewrite(spec, "fixed", "T01", shown)


def test_every_variant_must_resolve_the_operation_as_the_scorer_does(tmp_path):
    """SubjectSpec.operation (the scoring stream's field) resolves to a line in each variant's own source; generate
    refuses a spec whose anchor some variant does not contain exactly once in the method."""
    from lwt.challenges import Operation, generate, operation_lines
    subject = _dev_subject(tmp_path / "subject")
    spec = _dev_spec()
    lines = {r["family"] + "/" + r["base"]: operation_lines(Path(r["source"]), spec.operation)
             for r in generate(spec, subject, tmp_path / "out")}
    assert lines["T00/vulnerable"] == lines["T01/vulnerable"] == lines["T09/vulnerable"] == (19, 19)
    assert lines["REF/vulnerable"] == lines["T05/vulnerable"] == lines["T00/fixed"] == (23, 23)
    assert lines["T02/fixed"] == (20, 20)                   # the check became one call
    in_class = Operation(spec.file, "Extract.extractFile", "new FileOutputStream(")
    assert operation_lines(subject / "vulnerable", in_class) == (19, 19)
    with pytest.raises(ValueError):                         # T01 renames f: the anchor must avoid renamed names
        generate(_dev_spec(operation=Operation(spec.file, "extractFile", "new FileOutputStream( f )")), subject,
                 tmp_path / "out")
    (subject / "other" / spec.file).parent.mkdir(parents=True)
    (subject / "other" / spec.file).write_text(_EXTRACT.replace("    }\n}\n", "    }\n\n    void g( File f ) throws "
                                                               "IOException\n    {\n        new FileOutputStream( f ).close();\n    }\n}\n"))
    assert operation_lines(subject / "other", spec.operation) == (19, 19)      # another method's write does not count
    (subject / "other" / spec.file).write_text(_EXTRACT.replace("        out.close();\n",
                                                               "        out.close();\n        new FileOutputStream( f ).close();\n"))
    with pytest.raises(ValueError):
        operation_lines(subject / "other", spec.operation)


def test_public_records_are_unchanged_by_an_operation(tmp_path):
    """The scorer resolves the operation itself, so the public records and labels stay as they were."""
    from lwt.challenges import generate, write_records
    subject = _dev_subject(tmp_path / "subject")
    written = []
    for spec in (_dev_spec(), _dev_spec(operation=None)):
        write_records(generate(spec, subject, tmp_path / "out"), tmp_path / "public.jsonl", tmp_path / "labels.csv")
        written.append(((tmp_path / "public.jsonl").read_bytes(), (tmp_path / "labels.csv").read_bytes()))
    assert written[0] == written[1]


def test_the_module_root_bounds_what_is_rewritten_and_compiled(tmp_path):
    from lwt.challenges import generate
    subject = _dev_subject(tmp_path / "subject")
    with pytest.raises(ValueError):                         # the target file must lie in the module root
        generate(_dev_spec(module_root="src/main/java"), subject, tmp_path / "out")
    with pytest.raises(ValueError):                         # and so must a helper class
        generate(_dev_spec(helper_class=("lib/PathChecks.java", "class PathChecks {}\n")), subject, tmp_path / "out")
    row = generate(_dev_spec(), subject, tmp_path / "out")[0]
    assert (Path(row["source"]) / "mod/src/org/example/Extract.java").is_file()


@javac
def test_errors_elsewhere_leave_the_edit_checked(tmp_path):
    """What does not resolve is used only outside the target file: every rewrite is checked, at shifted lines too."""
    verdicts = _judge(tmp_path, _dev_spec(), ("T00", "T01", "T05", "T09"), _dev_subject(tmp_path / "s", _EXTRACT_CLEAN))
    assert {v["status"] for v in verdicts.values()} == {"inherited"} and len(verdicts) == 8
    assert {(v["errors"], v["base_errors"]) for v in verdicts.values()} == {(1, 1)}
    sources = (tmp_path / "compiled" / "CVE-0000-0001.vulnerable" / "sources.txt").read_text().split()
    assert len(sources) == 2 and all("/mod/src/" in s for s in sources)   # nothing outside the module root


@javac
def test_errors_in_the_target_file_leave_an_edit_unverified(tmp_path):
    """T00 is the base; T01 a checked renaming, whose message `location: variable sink of type Sink` takes the new
    name; an edit beside code javac cannot check is unverified, never inherited (review TP-003). (Here T05's check is
    the reference check, so T05 on the fixed base edits nothing.)"""
    verdicts = _judge(tmp_path, _dev_spec(), ("T00", "T01", "T05", "T09"), _dev_subject(tmp_path / "s"))
    assert {k: v["status"] for k, v in verdicts.items()} == {
        ("T00", "vulnerable"): "inherited", ("T00", "fixed"): "inherited", ("T01", "vulnerable"): "inherited",
        ("T01", "fixed"): "inherited", ("T05", "vulnerable"): "unverified", ("T05", "fixed"): "inherited",
        ("T09", "vulnerable"): "unverified", ("T09", "fixed"): "unverified"}
    assert "outside the edit" in verdicts[("T05", "vulnerable")]["unchecked"][0]


@javac
def test_planted_mistakes_are_new_errors(tmp_path):
    """An unknown variable (attribution) and an undeclared checked exception (flow analysis, which javac would skip after
    the errors in Other.java without JAVAC_ERROR_FLAGS) are rejected."""
    spec = _dev_spec(checks={"T05": _CHECK.replace("dir.getCanonicalPath", "destDir.getCanonicalPath"),
                             "T07": _CHECK.replace("new IOException", "new Exception")})
    verdicts = _judge(tmp_path, spec, ("T05", "T07"), _dev_subject(tmp_path / "s", _EXTRACT_CLEAN))
    assert {v["status"] for v in verdicts.values()} == {"new"}
    assert [m.split(": ", 1)[1] for m in verdicts[("T05", "vulnerable")]["new"]] == [
        "cannot find symbol | symbol: variable destDir | location: class Extract"]
    assert [m.split(": ", 1)[1] for m in verdicts[("T07", "fixed")]["new"]] == [
        "unreported exception Exception; must be caught or declared to be thrown"]


@javac
def test_fewer_errors_than_the_base_are_not_inherited(tmp_path):   # review TP-003, her first example
    """Two calls on a missing class replaced by one misspelled call: 1 error where the base had 2. Javac cannot check
    the new call, so the variant is unverified (with the dependency it does not compile)."""
    ref = "        Ghost.one();\n        Ghost.two();\n"
    job = "class Job {\n    void run() {\n" + ref + "    }\n}\n"
    spec = _job_spec(vuln_anchor="        Ghost.one();\n", ref_check=ref, checks={"T05": "        Ghost.misspelled();\n"})
    subject = _job_subject(tmp_path / "s", job, job.replace(ref, "        Ghost.one();\n"))
    verdict = _judge(tmp_path, spec, ("T05",), subject)[("T05", "fixed")]
    assert verdict["status"] == "unverified" and (verdict["errors"], verdict["base_errors"]) == (1, 2)


@javac
def test_a_move_into_another_binding_is_not_inherited(tmp_path):   # review TP-003, her second example (T09)
    """s.audit() moved from one block to another whose local s has another class Sink: the message is the same, the
    receiver is not."""
    job = ("class Job {\n    void run() {\n        {\n            class Sink extends Parent {}\n            Sink s = new Sink();\n"
           "            s.audit();\n        }\n        {\n            class Sink {}\n            final Sink s = new Sink();\n"
           "        }\n    }\n}\n")
    ref = "            s.audit();\n"
    spec = _job_spec(vuln_anchor="            Sink s = new Sink();\n", ref_check=ref,
                     late_anchor="            final Sink s = new Sink();\n", checks={"T09": ref})
    verdicts = _judge(tmp_path, spec, ("T00", "T09"), _job_subject(tmp_path / "s", job, job.replace(ref, "")))
    assert verdicts[("T00", "fixed")]["status"] == "inherited"
    assert verdicts[("T09", "fixed")]["status"] == "unverified"


@javac
def test_a_faithful_rename_of_location_is_inherited(tmp_path):   # review TP-004, javac's own word "location"
    job = "class Job extends Parent {\n    void run(int location) {\n        ping(location);\n    }\n}\n"
    spec = _job_spec(renames={"location": "destination"})
    verdict = _judge(tmp_path, spec, ("T01",), _job_subject(tmp_path / "s", job))[("T01", "fixed")]
    assert verdict == {"status": "inherited", "errors": 2, "base_errors": 2}


@javac
def test_an_unresolved_catch_type_leaves_a_new_throw_unverified(tmp_path):   # the review's catch probe
    job = ("class Job {\n    void work() throws ServiceException {}\n    void run() {\n        try {\n            work();\n"
           "        } catch (ServiceException ex) { }\n    }\n}\n")
    ref = "            work();\n"
    spec = _job_spec(vuln_anchor=ref, ref_check=ref, checks={"T05": ref + "            throw new java.io.IOException();\n"})
    assert _judge(tmp_path, spec, ("T05",), _job_subject(tmp_path / "s", job))[("T05", "fixed")]["status"] == "unverified"


@javac
def test_a_compiler_failure_is_never_judged(tmp_path):   # review TP-002: exit 2 (bad release) and exit 4 (a module)
    from lwt.challenges import CompilerFailure, compile_check
    job = "package demo;\nclass Job {\n    void run() {\n        int n = 1;\n    }\n}\n"
    subject = _job_subject(tmp_path / "s", job, files={"module-info.java": "module demo {}\n"})
    with pytest.raises(CompilerFailure, match="exited 2"):
        compile_check(subject / "fixed", [], tmp_path / "bad-release", "mod", release="1")
    with pytest.raises(CompilerFailure, match="exited 4"):
        compile_check(subject / "fixed", [], tmp_path / "module-8", "mod", release="8")
    assert compile_check(subject / "fixed", [], tmp_path / "module-11", "mod", release="11") == (True, [])
    spec = _job_spec(file="mod/Job.java", vuln_anchor="        int n = 1;\n", ref_check="        int n = 1;\n",
                     checks={"T05": '        int n = "bad";\n'})
    with pytest.raises(CompilerFailure):                    # the base must compile normally before variants are judged
        _judge(tmp_path, spec, ("T05",), subject)
    assert _judge(tmp_path / "r11", replace(spec, java_release="11"), ("T05",), subject)[("T05", "fixed")]["status"] == "new"


def test_an_evaluator_spec_never_reaches_target_side_steps(tmp_path, monkeypatch):   # review TP-001
    """A held-out target's spec lives in the evaluator's registry (private_evaluation/specs), which the generator and the
    scorer read; the reference pair that target-side steps load (refinement, the recognizer, the offer) stays the public
    one, whatever that spec names."""
    from lwt import challenges, protocol_a, refine_run
    from lwt.config import LwtPaths
    paths = LwtPaths(tmp_path / "repo", tmp_path / "data")
    cve = "CVE-0000-0003"
    (paths.data / "data/subjects/manifests").mkdir(parents=True)
    (paths.data / "data/subjects/manifests" / f"{cve}.json").write_text(json.dumps({"vulnerable_db": "v", "fixed_db": "f"}))
    monkeypatch.setattr(protocol_a, "fix_methods", lambda c: ["Public.java::publicMethod"])
    monkeypatch.setattr(protocol_a, "present_methods", lambda src, fixes: list(fixes))
    monkeypatch.setattr(protocol_a, "load_db", lambda path: None)
    loaders = [getattr(refine_run, n) for n in ("reference_cases", "public_reference_cases") if hasattr(refine_run, n)]

    def target_side():
        return [[(c.case_id, str(c.source), c.target_methods, c.sink_methods, c.expected) for c in load(paths, cve)]
                for load in loaders]

    before = target_side()
    private = tmp_path / "repo" / "private_evaluation"
    (private / "specs").mkdir(parents=True)
    (private / "specs" / f"{cve}.py").write_text(
        "from lwt.challenges import SubjectSpec\n"
        f"SPEC = SubjectSpec(cve={cve!r}, file='LabelBuilder.java', method='chosenByTheLabelBuilder', vuln_anchor='',\n"
        "                   ref_check='', late_anchor='', checks={}, reference_escapes=frozenset(), renames={},\n"
        "                   sink_methods=('Other.java::chosenSink',))\n")
    assert challenges.spec_for(cve, private).method == "chosenByTheLabelBuilder"
    assert cve not in challenges.SUBJECTS
    assert target_side() == before and before[0][0][2] == ("Public.java::publicMethod",)
    (private / "specs" / "CVE-2018-1002200.py").write_text((private / "specs" / f"{cve}.py").read_text())
    with pytest.raises(ValueError):                         # a development subject cannot also be an evaluator target
        challenges.spec_for("CVE-2018-1002200", private)


def test_spans_and_anchors_count_code_only():   # review TP-008, her probe and its relatives
    from lwt.challenges import code_mask, method_spans
    job = ('class Job {\n    void select() {\n        String left = "{";\n    }\n    void other() {\n'
           '        String right = "}";\n        System.out.println(right);\n    }\n}\n')
    assert method_spans(job, "select", "Job") == [(2, 4)]               # was (2, 8): the brace in "{" opened a block
    tricky = ("class Job {\n    // void select() {\n    void select() {\n        char c = '{';\n        /* } */\n"
              '        String t = """\n            }\n            """;\n    }\n    void other() {\n    }\n}\n')
    assert method_spans(tricky, "select", "Job") == [(3, 9)]
    assert code_mask('a("x{")/*}*/;') == 'a(    )     ;' and len(code_mask(tricky)) == len(tricky)


def test_target_spans_and_classify_ignore_braces_in_literals(tmp_path):   # review TP-008, protocol_a
    from lwt.challenges import Operation, operation_lines
    from lwt.protocol_a import classify, target_spans
    (tmp_path / "Job.java").write_text('class Job {\n    void select() {\n        String left = "{";\n    }\n'
                                       '    void other() {\n        String right = "}";\n'
                                       '        System.out.println(right);\n    }\n}\n')
    spans = target_spans(tmp_path, ["Job.java::Job.select"])
    assert spans == {"Job.java": [(2, 4)]}
    with pytest.raises(ValueError):                         # the next method's call is not select's operation
        operation_lines(tmp_path, Operation("Job.java", "Job.select", "System.out.println("))
    sarif = tmp_path / "alerts.sarif"
    sarif.write_text(json.dumps({"runs": [{"results": [{"locations": [{"physicalLocation": {
        "artifactLocation": {"uri": "Job.java"}, "region": {"startLine": 7}}}]}]}]}))
    assert classify(sarif, spans)["positive"] is False
    (tmp_path / "Op.java").write_text('class Op {\n    void w() {\n        // out.write(1);\n        log("out.write(");\n'
                                      '        out.write(1);\n    }\n}\n')
    assert operation_lines(tmp_path, Operation("Op.java", "w", "out.write(")) == (5, 5)


def test_a_challenge_that_cannot_be_written_does_not_stop_the_others(tmp_path):   # review TP-007
    from lwt.challenges import generate
    subject = _dev_subject(tmp_path / "subject")
    spec = _dev_spec(late_anchor="        no such line;\n")    # only T09 uses the late anchor
    with pytest.raises(ValueError):
        generate(spec, subject, tmp_path / "out")
    failed = []
    rows = generate(spec, subject, tmp_path / "out", failures=failed)
    assert {r["family"] for r in failed} == {"T09"} and all("late anchor" in r["error"] for r in failed)
    assert {r["family"] for r in rows} == {"T00", "T01", "T02", "REF", "T05"}
    assert not any((tmp_path / "out" / r["challenge_id"]).exists() for r in failed)
    assert {"escapes", "label_cve", "label_strict"} <= set(failed[0])   # its label row is still written


def test_t01_keeps_literals_and_refuses_a_field_name():   # review TP-004, her two round-2 probes
    from lwt.challenges import rewrite
    literal = ('class Job {\n    static boolean run(String mode) {\n        return " mode ".equals(mode);\n    }\n}\n')
    renamed = rewrite(_job_spec(renames={"mode": "choice"}), "fixed", "T01", literal)
    assert '" mode ".equals(choice)' in renamed and "String choice" in renamed
    field = ("class Job {\n    boolean count = true;\n    boolean total = false;\n    boolean run() {\n        {\n"
             "            boolean count = false;\n            if (count) return false;\n        }\n        return count;\n"
             "    }\n}\n")
    with pytest.raises(ValueError, match="field"):
        rewrite(_job_spec(renames={"count": "total"}), "fixed", "T01", field)


@javac
def test_an_edit_that_uses_an_unresolved_declaration_elsewhere_is_unverified(tmp_path):   # review TP-003, her probe
    """Service.value() returns Value, which does not resolve, so javac accepts it as a boolean; with Value it would
    not. The edit names Service, which the base's error ties to the missing Value."""
    anchor = "        Service.value();\n"
    job = "class Job {\n    void run() {\n" + anchor + "    }\n}\n"
    spec = _job_spec(vuln_anchor=anchor, ref_check=anchor, checks={"T05": "        boolean ok = Service.value();\n"})
    subject = _job_subject(tmp_path / "s", job, files={"Service.java": "class Service {\n    static Value value() { "
                                                                       "return null; }\n}\n"})
    verdict = _judge(tmp_path, spec, ("T05",), subject)[("T05", "fixed")]
    assert verdict["status"] == "unverified" and "Service" in verdict["unchecked"][0]


@javac
def test_t04_and_t04b_helpers_are_judged_alike(tmp_path):   # review S6-SCORE-011
    """Byte-identical helpers that repeat the base's unresolved-package error: both variants are unverified, so the
    second member of the pair keeps its database too."""
    from lwt.challenges import compile_check, generate, inherited_error_verdict
    helper = ("mod/src/org/example/PathChecks.java", "package org.example;\n\nimport java.io.File;\n\n"
              "public final class PathChecks\n{\n    static org.missing.Base last;\n\n"
              "    public static boolean isInside( File d, File f )\n    {\n        return f.getPath().startsWith( "
              "d.getPath() + File.separator );\n    }\n}\n")
    check = _CHECK.replace("!f.getCanonicalPath().startsWith( dir.getCanonicalPath() )", "!PathChecks.isInside( dir, f )")
    spec = _dev_spec(checks={"T04": check}, helper_class=helper)
    subject = _dev_subject(tmp_path / "s", _EXTRACT_CLEAN)
    row = next(r for r in generate(spec, subject, tmp_path / "v") if r["family"] == "T04" and r["base"] == "fixed")
    base_errors = compile_check(subject / "fixed", [], tmp_path / "base", "mod/src")[1]
    errors = compile_check(Path(row["source"]), [], tmp_path / "variant", "mod/src")[1]
    assert any(d.path == helper[0] for d in errors)
    verdicts = {f: inherited_error_verdict(spec, f, subject / "fixed", Path(row["source"]), base_errors, errors)
                for f in ("T04", "T04B")}
    assert verdicts["T04"] == verdicts["T04B"] and verdicts["T04"]["status"] == "unverified"


_EXTRACTOR_LOG = """\
[2026-11-12 01:04:05] [javac-extractor-1] Fetch https://repo.maven.apache.org/maven2/junit/junit/4.12/junit-4.12.jar
[2026-11-12 01:04:05] [javac-extractor-1] Fetch https://repo.maven.apache.org/maven2/org/codehaus/plexus/plexus-utils/3.0.24/plexus-utils-3.0.24.jar
[2026-11-12 01:04:05] [javac-extractor-1] Fetch file:///codeql/java/tools/ferstl-depgraph-dependencies/com/google/code/findbugs/jsr305/3.0.2/jsr305-3.0.2.jar
[2026-11-12 01:04:05] [javac-extractor-1] Fetch https://repo.maven.apache.org/maven2/org/tukaani/xz/1.6/xz-1.6.jar
[2026-11-12 01:04:05] [javac-extractor-1] Added 4 classpath entries inferred from build files
[2026-11-12 01:04:06] [javac-extractor-1] Fetch https://repo.maven.apache.org/maven2/plexus/plexus-archiver/1.0-alpha-2/plexus-archiver-1.0-alpha-2.jar
[2026-11-12 01:04:06] [javac-extractor-1]   Adding container RemoteArchiveContainer[https://repo.maven.apache.org/maven2, plexus:plexus-archiver:jar:1.0-alpha-2] to the classpath
[2026-11-12 01:04:06] [javac-extractor-1]   Adding container RemoteArchiveContainer[https://repo.gradle.org/gradle/libs-releases, org.gradle:gradle-tooling-api:jar:7.3-20210825160000+0000] to the classpath
[2026-11-12 01:04:06] [javac-extractor-1] Processing JAR file: /cache/codeql-dbs/.k.tmp-1/db/working/jars/junit/junit/4.12/junit-4.12.jar
"""


def test_the_classpath_an_extraction_accepted_and_where_it_differs(tmp_path):   # reviews TP-005, S6-SCORE-010
    import gzip
    from lwt.challenges import extractor_jars, imported_names, jar_drift, package_providers, pair_jar_drift
    db = tmp_path / "db-record"
    (db / "db" / "log").mkdir(parents=True)
    (db / "db" / "log" / "javac-extractor-1.log").write_text(_EXTRACTOR_LOG)
    reference = extractor_jars(db)
    assert reference == {"com.google.code.findbugs:jsr305": ["3.0.2"], "junit:junit": ["4.12"],
                         "org.codehaus.plexus:plexus-utils": ["3.0.24"], "org.gradle:gradle-tooling-api":
                         ["7.3-20210825160000+0000"], "org.tukaani:xz": ["1.6"],
                         "plexus:plexus-archiver": ["1.0-alpha-2"]}       # xz was never read, but it was on the path
    inferred = {**reference, "org.codehaus.plexus:plexus-utils": ["4.0.0"]}
    assert jar_drift(reference, inferred) == {"org.codehaus.plexus:plexus-utils": [["3.0.24"], ["4.0.0"]]}
    source = ("package p;\nimport java.io.File;\nimport org.codehaus.plexus.util.cli.Commandline.Argument;\n"
              "import static org.junit.Assert.*;\n// import org.tukaani.xz.XZ;\n")
    assert imported_names(source) == {"java.io.File", "org.codehaus.plexus.util.cli.Commandline.Argument",
                                      "org.junit.Assert"}
    with gzip.open(tmp_path / "jar-index.gz", "wt") as f:
        f.write("https://repo.maven.apache.org/maven2\n$dep=x:y:jar:1\n"
                "org/codehaus/plexus/util/cli=org.codehaus.plexus:plexus-utils:jar:4.0.0\n"
                "org/codehaus/plexus=org.codehaus.plexus:plexus-wrong:jar:1\n"
                "org/junit=junit:junit:jar:4.13.2\n")
    assert package_providers(imported_names(source), tmp_path / "jar-index.gz") == {
        "org.codehaus.plexus:plexus-utils", "junit:junit"}       # the nested type finds its own package
    anchor = {"jars": reference, "scored_providers": []}
    twin = {"jars": inferred, "scored_providers": ["org.codehaus.plexus:plexus-utils"]}   # e.g. T04B's helper imports it
    assert pair_jar_drift(anchor, twin) == ["org.codehaus.plexus:plexus-utils"]
    assert pair_jar_drift(anchor, {**twin, "scored_providers": ["junit:junit"]}) == []
    assert pair_jar_drift({"scored_providers": []}, twin) is None          # no inventory recorded: unknown (TP-009)
    empty = {"jars": {}, "scored_providers": []}                           # a verified empty classpath: no drift
    assert pair_jar_drift(empty, empty) == []


def test_review_decisions_survive_only_for_the_reviewed_programs(tmp_path):   # review TP-006, her retry probe
    import csv
    from lwt.challenges import PRIVATE_FIELDS, database_programs, keep_reviewed, record_reviewed_programs

    def write(path, rows):
        with path.open("w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=rows[0].keys())
            w.writeheader()
            w.writerows(rows)

    def row(cid, status, program, label="vulnerable"):
        return {"challenge_id": cid, "cve": "CVE-1", "base": "fixed", "family": "T05", "escapes": "sibling",
                "label_cve": label, "label_strict": "vulnerable", "label_status": status, "program": program}

    dbs = tmp_path / "CVE-1.dbs.jsonl"
    lines = []
    for cid, digest in (("A", "a1"), ("B", "b1"), ("C", "c1")):    # D was never built: no database to tell its program
        (tmp_path / "dbs" / cid).mkdir(parents=True)
        (tmp_path / "dbs" / cid / "LWT_DB.json").write_text(json.dumps({"spec": {"source_digest": digest}}))
        lines.append(json.dumps({"challenge_id": cid, "db": str(tmp_path / "dbs" / cid / "db")}))
    dbs.write_text("\n".join(lines) + "\n")
    assert database_programs(dbs) == {"A": "a1", "B": "b1", "C": "c1"}
    reviewed, candidates = tmp_path / "labels.csv", tmp_path / "labels.candidates.csv"
    write(reviewed, [{k: v for k, v in row(c, "accepted", "").items() if k != "program"} for c in "ABCD"])
    assert record_reviewed_programs(reviewed, database_programs(dbs)) == 3      # before any tree is replaced
    # Then the trees are regenerated: B's program changed (an interrupted run would leave it so), C's label changed.
    write(candidates, [row("A", "pending", "a1"), row("B", "pending", "b2"), row("C", "pending", "c1", "target_negative"),
                       row("D", "pending", "d1"), row("E", "pending", "e1")])
    assert keep_reviewed(candidates, reviewed) == (1, 4)
    with reviewed.open(newline="") as f:
        out = list(csv.DictReader(f))
    assert tuple(out[0]) == PRIVATE_FIELDS
    assert [(r["challenge_id"], r["label_status"]) for r in out] == [("A", "accepted"), ("B", "pending"), ("C", "pending"),
                                                                     ("D", "pending"), ("E", "pending")]
    assert keep_reviewed(candidates, reviewed) == (1, 4)          # a retry carries nothing more over
    assert not list(tmp_path.glob(".*.tmp"))                       # published whole


@javac
def test_prepare_challenges_records_every_challenge_and_keeps_its_reviews(tmp_path, monkeypatch):
    """scripts/prepare_challenges.py on a subject whose base does not compile (CodeQL faked; nothing leaves TMP_PATH):
    a variant with a new error gets no database, unverified and inherited ones are built; a challenge that cannot be
    written is recorded and the others are still prepared; each database row names its classpath, the providers of its
    own scored files (T04's helper included) and its drift; reviewed labels survive an unchanged regeneration."""
    import csv
    import gzip
    import importlib.util
    from types import SimpleNamespace
    driver_spec = importlib.util.spec_from_file_location("prepare_challenges",
                                                         Path(__file__).parents[1] / "scripts" / "prepare_challenges.py")
    driver = importlib.util.module_from_spec(driver_spec)
    driver_spec.loader.exec_module(driver)
    helper = ("mod/src/org/example/PathChecks.java", "package org.example;\n\nimport java.io.File;\n"
              "import org.codehaus.plexus.util.FileUtils;\n\npublic final class PathChecks\n{\n"
              "    public static boolean isInside( File d, File f )\n    {\n        return true;\n    }\n}\n")
    spec = _dev_spec(checks={"T07": _CHECK.replace("new IOException", "new Exception"),     # T07: a new error
                             "T04": _CHECK.replace("!f.getCanonicalPath().startsWith( dir.getCanonicalPath() )",
                                                   "!PathChecks.isInside( dir, f )"),
                             "T09": _CHECK},
                     helper_class=helper, late_anchor="        no such line;\n")             # T09 cannot be written
    data, repo = tmp_path / "data", tmp_path / "repo"
    subject = _dev_subject(data / "data" / "subjects" / "src" / spec.cve)
    for base in ("vulnerable", "fixed"):                    # the base fails on the helper's import too
        (subject / base / "mod/src/org/example/Uses.java").write_text(
            "package org.example;\n\nimport org.codehaus.plexus.util.FileUtils;\n\nclass Uses\n{\n}\n")
    recipe = {**driver.RECIPE, "unresolved_ok": True}       # D-056's, as the fresh test's QTIWorks
    for name in ("ref-vulnerable", "ref-fixed"):
        (data / name / "db" / "log").mkdir(parents=True)
        (data / name / "db" / "log" / "javac-extractor-1.log").write_text(_EXTRACTOR_LOG)
        (data / name / "LWT_DB.json").write_text(json.dumps({"spec": {"build_recipe": recipe}}))
    (data / "data/subjects/manifests").mkdir(parents=True)
    (data / "data/subjects/manifests" / f"{spec.cve}.json").write_text(json.dumps(
        {"vulnerable_db": str(data / "ref-vulnerable" / "db"), "fixed_db": str(data / "ref-fixed" / "db")}))
    (tmp_path / "codeql" / "java").mkdir(parents=True)
    with gzip.open(tmp_path / "codeql" / "java" / "jar-index.gz", "wt") as f:
        f.write("org/codehaus/plexus/util=org.codehaus.plexus:plexus-utils:jar:4.0.0\n")
    built = []

    class FakeRunner:
        codeql_home = tmp_path / "codeql"

        def __init__(self, paths, codeql_home):
            pass

        def create_db(self, src, db_spec):
            built.append(src.parent.name)
            assert db_spec.build_recipe == recipe            # built as its base's reference database was
            record = tmp_path / "dbs" / src.parent.name
            (record / "db" / "log").mkdir(parents=True, exist_ok=True)
            (record / "db" / "log" / "javac-extractor-1.log").write_text(_EXTRACTOR_LOG.replace("3.0.24", "4.0.0"))
            (record / "LWT_DB.json").write_text(json.dumps({"spec": {"source_digest": db_spec.source_digest}}))
            return SimpleNamespace(database=record / "db", path=record, key=f"key-{src.parent.name}", meta={})

    monkeypatch.setattr(driver, "LwtPaths", SimpleNamespace(from_env=lambda: SimpleNamespace(data=data, tools=data / "tools")))
    monkeypatch.setattr(driver, "CodeQLRunner", FakeRunner)
    monkeypatch.setattr(driver, "REPO_ROOT", repo)
    monkeypatch.setattr(driver, "spec_for", lambda cve, private: spec)   # the registry has its own test
    assert driver.main([spec.cve]) == 0
    root = data / "data" / "challenges"
    rows = {r["challenge_id"]: r for r in map(json.loads, (root / f"{spec.cve}.dbs.jsonl").read_text().splitlines())}
    assert all(datetime.fromisoformat(r["published"]).tzinfo for r in rows.values())   # S6-PL-004
    families = {c.challenge_id: (c.family, c.base) for c in plan(spec)}
    assert len(rows) == len(families)                       # every planned challenge has a status
    status = {families[cid]: r["error_kind"] if r["compile"] is None else r["compile"]["status"] for cid, r in rows.items()}
    assert status == {("T00", "vulnerable"): "inherited", ("T00", "fixed"): "inherited",
                      ("T01", "vulnerable"): "inherited", ("T01", "fixed"): "inherited", ("T02", "fixed"): "unverified",
                      ("REF", "vulnerable"): "unverified", ("T04", "vulnerable"): "unverified",
                      ("T04", "fixed"): "unverified", ("T07", "vulnerable"): "new", ("T07", "fixed"): "new",
                      ("T09", "vulnerable"): "generation", ("T09", "fixed"): "generation"}
    assert sorted(built) == sorted(cid for cid, r in rows.items() if status[families[cid]] in ("inherited", "unverified"))
    t04 = next(r for cid, r in rows.items() if families[cid] == ("T04", "fixed"))
    t00 = next(r for cid, r in rows.items() if families[cid] == ("T00", "fixed"))
    assert t04["scored_providers"] == ["org.codehaus.plexus:plexus-utils"] and t00["scored_providers"] == []
    assert t04["drift_touches_scored_code"] == ["org.codehaus.plexus:plexus-utils"]   # the helper imports it
    assert t04["jars"]["org.tukaani:xz"] == ["1.6"]         # the full classpath the extractor accepted
    labels = repo / "private_evaluation" / f"{spec.cve}.labels.csv"
    with labels.open(newline="") as f:
        reviewed = [{**r, "label_status": "accepted"} for r in csv.DictReader(f)]
    with labels.open("w", newline="") as f:                 # the labels are reviewed; regenerating changes no program
        w = csv.DictWriter(f, fieldnames=reviewed[0].keys())
        w.writeheader()
        w.writerows(reviewed)
    assert driver.main([spec.cve]) == 0
    with labels.open(newline="") as f:
        after = {r["challenge_id"]: r["label_status"] for r in csv.DictReader(f)}
    assert {families[cid] for cid, s in after.items() if s == "accepted"} == {
        families[cid] for cid, r in rows.items() if r.get("program")}       # what could not be written stays pending
    # An interrupted run leaves its marker, and the records are refused until a run completes (review TP-007).
    from lwt.challenges import preparing, require_published
    assert not preparing(root, spec.cve).exists()
    require_published(root, spec.cve)

    def stop(*args, **kwargs):
        raise KeyboardInterrupt
    monkeypatch.setattr(driver, "judge_compiles", stop)
    with pytest.raises(KeyboardInterrupt):
        driver.main([spec.cve])
    assert preparing(root, spec.cve).exists() and (root / f"{spec.cve}.dbs.jsonl").exists()
    with pytest.raises(RuntimeError, match="preparation"):
        require_published(root, spec.cve)


def test_existing_pairs_keep_their_place_when_one_member_is_older(tmp_path):   # review TP-009
    """The development pairs on the fixed base (T00 with T07F, T08F, T09F; T04 with T04B): their ordinary rows were
    written before rows recorded a classpath, their twins after. Read from both members' own extraction logs and
    sources, no pair drifts, so all of them stay in the primary view."""
    from lwt.challenges import challenge_id, pair_jar_drift, with_inventory
    data = SUBJECT_ROOT.parent.parent / "challenges"
    jar_index = SUBJECT_ROOT.parents[2] / "tools" / "codeql-2.22.2" / "codeql" / "java" / "jar-index.gz"
    if not (data / "CVE-2018-1002200.twins.dbs.jsonl").exists() or not jar_index.exists():
        pytest.skip("development twins not prepared on this machine")

    def rows(cve: str, suffix: str) -> dict:
        public = {r["challenge_id"]: r for r in map(json.loads, (data / f"{cve}{suffix}.public.jsonl").read_text().splitlines())}
        return {r["challenge_id"]: {**public[r["challenge_id"]], **r}
                for r in map(json.loads, (data / f"{cve}{suffix}.dbs.jsonl").read_text().splitlines())}

    for cve in ("CVE-2018-1002200", "CVE-2018-1002202"):
        ordinary, twins = rows(cve, ""), rows(cve, ".twins")
        ids = {f: challenge_id(cve, "fixed", f) for f in ("T00", "T04", "T07F", "T08F", "T09F", "T04B")}
        pairs = [("T00", "T07F"), ("T00", "T08F"), ("T00", "T09F"), ("T04", "T04B")]
        written = {f: (ordinary | twins)[ids[f]] for f in ids}
        assert [pair_jar_drift(written[a], written[t], jar_index=jar_index) for a, t in pairs] == [[], [], [], []], cve
        legacy = {k: v for k, v in written["T00"].items() if k not in ("jars", "scored_providers")}   # an older row
        assert pair_jar_drift(legacy, written["T07F"]) is None                    # unknown, not drift
        assert pair_jar_drift(legacy, written["T07F"], jar_index=jar_index) == []  # completed from its own log
        members = {f: with_inventory(written[f], jar_index=jar_index) for f in ids}
        assert all("jars" in m and "scored_providers" in m for m in members.values())
        assert [pair_jar_drift(members[a], members[t]) for a, t in pairs] == [[], [], [], []], cve
    t04 = {k: v for k, v in written["T04"].items() if k not in ("jars", "scored_providers")}
    helper = next(m.split("::")[0] for m in t04["target_methods"] if "PathChecks" in m)
    (tmp_path / "partial" / helper).parent.mkdir(parents=True)              # only the helper of the T04 tree
    (tmp_path / "partial" / helper).write_text((Path(t04["source"]) / helper).read_text())
    assert "scored_providers" not in with_inventory({**t04, "source": str(tmp_path / "partial")}, jar_index=jar_index)


@javac
def test_a_helper_using_a_member_of_a_class_with_a_missing_package_is_unverified(tmp_path):   # review TP-003, round 3
    """Service.value() returns ext.Value, from a package that does not exist: javac then accepts it as a boolean. The
    edit names Service, a class declared in the file whose import fails."""
    anchor = "        Service.value();\n"
    job = "class Job {\n    void run() {\n" + anchor + "    }\n}\n"
    spec = _job_spec(vuln_anchor=anchor, ref_check=anchor, checks={"T05": "        boolean ok = Service.value();\n"})
    subject = _job_subject(tmp_path / "s", job, files={"Service.java": "class Service {\n    static ext.Value value() { "
                                                                       "return null; }\n}\n"})
    verdict = _judge(tmp_path, spec, ("T05",), subject)[("T05", "fixed")]
    assert verdict["status"] == "unverified" and "Service" in verdict["unchecked"][0]


def _twin_driver(tmp_path, monkeypatch):
    """scripts/prepare_twins.py on a development subject under TMP_PATH, CodeQL faked: (driver module, spec, data root,
    repository)."""
    import gzip
    import importlib.util
    from types import SimpleNamespace
    from lwt.challenges import plan_twins
    scripts = Path(__file__).parents[1] / "scripts"
    monkeypatch.syspath_prepend(str(scripts))
    driver_spec = importlib.util.spec_from_file_location("prepare_twins", scripts / "prepare_twins.py")
    driver = importlib.util.module_from_spec(driver_spec)
    driver_spec.loader.exec_module(driver)
    spec = _dev_spec()
    data, repo = tmp_path / "data", tmp_path / "repo"
    (repo / "private_evaluation").mkdir(parents=True)
    _dev_subject(data / "data" / "subjects" / "src" / spec.cve)
    (data / "ref-fixed" / "db" / "log").mkdir(parents=True)
    (data / "ref-fixed" / "db" / "log" / "javac-extractor-1.log").write_text(_EXTRACTOR_LOG)
    recipe = {"dependency_network": "maven-central", "runner": "host", "unresolved_ok": True}   # D-056's, as QTIWorks'
    (data / "ref-fixed" / "LWT_DB.json").write_text(json.dumps({"spec": {"build_recipe": recipe}}))
    (data / "data/subjects/manifests").mkdir(parents=True)
    (data / "data/subjects/manifests" / f"{spec.cve}.json").write_text(json.dumps({"fixed_db": str(data / "ref-fixed" /
                                                                                                    "db")}))
    (tmp_path / "codeql" / "java").mkdir(parents=True)
    with gzip.open(tmp_path / "codeql" / "java" / "jar-index.gz", "wt") as f:
        f.write("org/missing=org.missing:missing:jar:1.0\n")

    class FakeRunner:
        codeql_home = tmp_path / "codeql"

        def __init__(self, paths, codeql_home, threads, ram_mb):
            assert (threads, ram_mb) == (4, 8192)

        def create_db(self, src, db_spec):
            assert db_spec.build_recipe == recipe          # a twin is built as its base's reference database was
            record = tmp_path / "dbs" / src.parent.name
            (record / "db" / "log").mkdir(parents=True, exist_ok=True)
            (record / "db" / "log" / "javac-extractor-1.log").write_text(_EXTRACTOR_LOG.replace("3.0.24", "4.0.0"))
            return SimpleNamespace(database=record / "db", path=record, key=f"key-{src.parent.name}", meta={})

    monkeypatch.setattr(driver, "LwtPaths",
                        SimpleNamespace(from_env=lambda: SimpleNamespace(data=data, tools=data / "tools")))
    monkeypatch.setattr(driver, "CodeQLRunner", FakeRunner)
    monkeypatch.setattr(driver, "REPO_ROOT", repo)
    monkeypatch.setattr(driver, "spec_for", lambda cve, private: spec)
    return driver, spec, data, repo


def test_prepare_twins_records_verdicts_and_jars_and_keeps_review_decisions(tmp_path, monkeypatch):
    """scripts/prepare_twins.py as prepare_challenges.py: the twins' own records, a compile verdict and the jars of
    every database, labels kept through keep_reviewed, and no twin id among the challenge ids. CodeQL is faked."""
    from lwt.challenges import plan_twins
    driver, spec, data, repo = _twin_driver(tmp_path, monkeypatch)
    assert driver.main([spec.cve]) == 0
    root = data / "data" / "challenges"
    from lwt.challenges import preparing, publish, require_published
    assert not preparing(root, spec.cve, "twins").exists()  # removed once the twin manifest is published
    rows = {r["challenge_id"]: r
            for r in map(json.loads, (root / f"{spec.cve}.twins.dbs.jsonl").read_text().splitlines())}
    assert set(rows) == {c.challenge_id for c in plan_twins(spec)} and not (root / f"{spec.cve}.dbs.jsonl").exists()
    assert all(datetime.fromisoformat(r["published"]).tzinfo for r in rows.values())   # when they became ready
    assert all(r["compile"]["status"] in ("ok", "inherited", "unverified") and r["db"] for r in rows.values())
    assert all(r["jar_drift"] == {"org.codehaus.plexus:plexus-utils": [["3.0.24"], ["4.0.0"]]} for r in rows.values())
    labels = repo / "private_evaluation" / f"{spec.cve}.twins.labels.csv"
    text = labels.read_text().replace(",pending,", ",accepted,")
    labels.write_text(text)                                 # reviewed; regenerating changes no program
    assert driver.main([spec.cve]) == 0
    assert labels.read_text() == text
    fetch = driver.fetch_jars

    def overlapped(*args, **kwargs):                        # prepare_challenges.py starts on this CVE meanwhile
        publish(preparing(root, spec.cve), "{}")
        return fetch(*args, **kwargs)
    monkeypatch.setattr(driver, "fetch_jars", overlapped)
    assert driver.main([spec.cve]) == 0                     # review S6-SCORE-015: each writer clears only its own
    assert preparing(root, spec.cve).exists() and not preparing(root, spec.cve, "twins").exists()
    with pytest.raises(RuntimeError, match="finish scripts/prepare_challenges.py"):
        require_published(root, spec.cve)                   # so the records stay refused until the other finishes
    with pytest.raises(RuntimeError, match="finish scripts/prepare_challenges.py"):
        driver.main([spec.cve])                             # and no twin run starts meanwhile
    preparing(root, spec.cve).unlink()
    (root / f"{spec.cve}.public.jsonl").write_text(json.dumps({"challenge_id": next(iter(rows))}) + "\n")
    with pytest.raises(SystemExit, match="twin ids already in the challenge records"):
        driver.main([spec.cve])


def test_an_interrupted_twin_preparation_recovers_through_the_label_chain(tmp_path, monkeypatch):
    """Review S6-PL-014: the twin writer stops after publishing its marker. A live writer still blocks a rerun; once
    the stopped writer's process is gone, the label chain resumed from the twins (`lwt.stage6_labels run --from
    twins`) rebuilds behind the marker, which the new run replaces at once, and publishes; readers are refused until
    the publication."""
    import subprocess
    import sys
    from lwt import stage6_labels as sl
    from lwt.challenges import preparing, require_published
    from lwt.config import LwtPaths
    driver, spec, data, repo = _twin_driver(tmp_path, monkeypatch)
    monkeypatch.setenv("LWT_DATA_ROOT", str(data))
    root, generate = data / "data" / "challenges", driver.generate
    marker = preparing(root, spec.cve, "twins")
    monkeypatch.setattr(driver, "generate", lambda *a, **k: (_ for _ in ()).throw(KeyboardInterrupt()))
    with pytest.raises(KeyboardInterrupt):                  # stopped after its marker was published
        driver.main([spec.cve])
    monkeypatch.setattr(driver, "generate", generate)
    with pytest.raises(RuntimeError, match="preparation in progress or interrupted"):
        require_published(root, spec.cve)
    live = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)", "scripts/prepare_twins.py"])
    try:                                                    # a writer that is still running blocks a rerun
        marker.write_text(json.dumps({**json.loads(marker.read_text()), "pid": live.pid}))
        with pytest.raises(RuntimeError, match=f"process {live.pid} is running"):
            driver.main([spec.cve])
    finally:
        live.kill()
        live.wait()
    gone = int(subprocess.run([sys.executable, "-c", "import os; print(os.getpid())"], capture_output=True,
                              text=True, check=True).stdout)
    marker.write_text(json.dumps({**json.loads(marker.read_text()), "pid": gone}))      # the stopped writer is gone
    paths, seen, fetch = LwtPaths(repo=repo, data=data), [], driver.fetch_jars

    def during(*args, **kwargs):                            # mid-rebuild: the marker is the new run's
        assert json.loads(marker.read_text())["pid"] == os.getpid()
        with pytest.raises(RuntimeError, match="preparation in progress or interrupted"):
            require_published(root, spec.cve)
        seen.append("rebuilding")
        return fetch(*args, **kwargs)
    monkeypatch.setattr(driver, "fetch_jars", during)
    sl.folder(paths).mkdir(parents=True, exist_ok=True)
    (sl.folder(paths) / f"{spec.cve}.json").write_text(json.dumps({      # the chain the stopped writer left (S6-PL-015)
        "cve": spec.cve, "status": "stopped", "pid": gone, "steps": [], "earlier": [],
        "stop": {"step": "twins", "exit": -15, "why": "stopped, resumable: prepare_twins.py was killed by signal 15 "
                                                      "(resume with --from twins)"}}))
    monkeypatch.setattr(sl, "_call", lambda cmd: driver.main([cmd[2]]) if cmd[1:2] == ["scripts/prepare_twins.py"]
                        else 0)
    rec = sl.run(paths, spec.cve, "twins")
    assert rec["status"] == "complete" and seen == ["rebuilding"] and not marker.exists()
    require_published(root, spec.cve)                       # published: the records are read again
    rows = [json.loads(line) for line in (root / f"{spec.cve}.twins.dbs.jsonl").read_text().splitlines()]
    assert rows and all(r["published"] for r in rows)


def test_a_challenge_writers_marker_is_claimed_back_only_from_a_writer_that_is_gone(tmp_path):
    """Review S6-PL-014, prepare_challenges.py's side: its marker blocks a second live writer, and an interrupted
    run's is replaced by the next run's, atomically; a marker that records no process is never taken over."""
    import subprocess
    import sys
    from lwt.challenges import claim_preparation, preparing
    marker = preparing(tmp_path, "CVE-1")
    gone = int(subprocess.run([sys.executable, "-c", "import os; print(os.getpid())"], capture_output=True,
                              text=True, check=True).stdout)
    marker.write_text(json.dumps({"started": "2026-11-27T10:00:00", "pid": gone}))
    claim_preparation(tmp_path, "CVE-1", "challenges")
    assert json.loads(marker.read_text())["pid"] == os.getpid()
    live = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)", "scripts/prepare_challenges.py"])
    try:
        marker.write_text(json.dumps({"pid": live.pid}))
        with pytest.raises(RuntimeError, match=f"process {live.pid} is running"):
            claim_preparation(tmp_path, "CVE-1", "challenges")
    finally:
        live.kill()
        live.wait()
    marker.write_text("{}")
    with pytest.raises(RuntimeError, match="records no process"):
        claim_preparation(tmp_path, "CVE-1", "challenges")



def test_a_stopped_twin_preparation_stops_its_codeql_processes_and_leaves_its_marker(tmp_path, monkeypatch):
    """The runners' note on S6-PL-014: a stopped label chain sends the operator's stop (SIGTERM) to prepare_twins.py,
    whose CodeQL jobs run in their own sessions (lwt.process.run_process). Its command line (`cli`, stop_on_signals)
    stops them and waits for them before it exits, leaving its marker for the restart."""
    import signal
    import subprocess
    import sys
    import time
    from lwt.challenges import preparing
    _, spec, data, repo = _twin_driver(tmp_path, monkeypatch)        # the files; the subprocess has its own fakes
    pids, logs = tmp_path / "codeql.pids", tmp_path / "codeql-logs"
    wrapper = tmp_path / "run_twins.py"
    wrapper.write_text(f"""
import importlib.util, os, sys
from pathlib import Path
from types import SimpleNamespace
sys.path[:0] = [{str(Path(__file__).parent)!r}, {str(Path(__file__).parents[1] / "scripts")!r}]
from test_challenges import _dev_spec
from lwt.process import run_process
spec = importlib.util.spec_from_file_location("prepare_twins", {str(Path(__file__).parents[1] / "scripts" /
                                                                    "prepare_twins.py")!r})
driver = importlib.util.module_from_spec(spec)
spec.loader.exec_module(driver)

class FakeRunner:                                   # each database build: a process in its own session, until stopped
    codeql_home = Path({str(tmp_path / "codeql")!r})

    def __init__(self, *args, **kwargs):
        pass

    def create_db(self, src, db_spec):
        log = Path({str(logs)!r}) / src.parent.name
        log.mkdir(parents=True, exist_ok=True)
        run_process(["sh", "-c", "echo $$ >> {pids}; exec sleep 120"], cwd=log, env=dict(os.environ), timeout_s=300,
                    stdout_path=log / "out", stderr_path=log / "err")

data = Path({str(data)!r})
driver.LwtPaths = SimpleNamespace(from_env=lambda: SimpleNamespace(data=data, tools=data / "tools"))
driver.CodeQLRunner, driver.REPO_ROOT = FakeRunner, Path({str(repo)!r})
driver.spec_for = lambda cve, private: _dev_spec()
sys.exit(driver.cli([_dev_spec().cve]))
""")
    proc = subprocess.Popen([sys.executable, str(wrapper)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    try:
        deadline = time.monotonic() + 180
        while not (pids.exists() and pids.read_text().strip()) and proc.poll() is None and time.monotonic() < deadline:
            time.sleep(0.2)
        assert proc.poll() is None, proc.stdout.read().decode()[-2000:]
        proc.send_signal(signal.SIGTERM)
        out = proc.communicate(timeout=120)[0].decode()
    finally:
        if proc.poll() is None:
            proc.kill()
    codeql = [int(p) for p in pids.read_text().split()]
    assert proc.returncode != 0 and "stopping" in out
    assert codeql and not any(Path(f"/proc/{p}").exists() for p in codeql)      # stopped before the driver exited
    assert preparing(data / "data" / "challenges", spec.cve, "twins").exists()  # left for the restart to take back


def test_a_storage_failure_stops_a_twin_preparation_resumable_with_its_marker_left(tmp_path, monkeypatch):
    """Label builder round 9: javac that cannot write its output raises OSError (lwt.challenges.compile_check). The
    twin driver's command line exits 75 on such a failure of the machine's storage (the label builder's
    storage_failure), with its marker left, so the label chain records the step as stopped and resumes it; any other
    error still raises."""
    import errno
    from lwt.challenges import preparing
    driver, spec, data, _ = _twin_driver(tmp_path, monkeypatch)
    monkeypatch.setattr(driver, "stop_on_signals", lambda: None)            # not in the test's own process
    root = data / "data" / "challenges"

    def full_disk(*args, **kwargs):
        raise OSError(errno.ENOSPC, "javac could not write its output: error: No space left on device")
    monkeypatch.setattr(driver, "judge_compiles", full_disk)
    assert driver.cli([spec.cve]) == 75
    assert preparing(root, spec.cve, "twins").exists() and not (root / f"{spec.cve}.twins.dbs.jsonl").exists()
    monkeypatch.setattr(driver, "judge_compiles", lambda *a, **k: (_ for _ in ()).throw(ValueError("a defect")))
    with pytest.raises(ValueError, match="a defect"):
        driver.cli([spec.cve])


def test_a_storage_failure_stops_a_challenge_preparation_resumable_with_its_marker_left(tmp_path, monkeypatch):
    """The same for scripts/prepare_challenges.py: an I/O error once its marker is claimed exits 75, the marker left."""
    import errno
    import importlib.util
    import subprocess
    from types import SimpleNamespace
    from lwt.challenges import preparing
    scripts = Path(__file__).parents[1] / "scripts"
    monkeypatch.syspath_prepend(str(scripts))
    driver_spec = importlib.util.spec_from_file_location("prepare_challenges", scripts / "prepare_challenges.py")
    driver = importlib.util.module_from_spec(driver_spec)
    driver_spec.loader.exec_module(driver)
    data, spec = tmp_path / "data", _dev_spec()
    monkeypatch.setattr(driver, "LwtPaths", SimpleNamespace(from_env=lambda: SimpleNamespace(data=data,
                                                                                             tools=data / "tools")))
    monkeypatch.setattr(driver, "CodeQLRunner", lambda *a, **k: SimpleNamespace(codeql_home=tmp_path / "codeql"))
    monkeypatch.setattr(driver, "REPO_ROOT", tmp_path / "repo")
    monkeypatch.setattr(driver, "spec_for", lambda cve, private: spec)
    monkeypatch.setattr(driver, "stop_on_signals", lambda: None)
    monkeypatch.setattr(driver, "record_reviewed_programs",
                        lambda *a: (_ for _ in ()).throw(OSError(errno.EIO, "Input/output error")))
    assert driver.cli([spec.cve]) == 75
    assert preparing(data / "data" / "challenges", spec.cve).exists()
    url = "https://repo1.maven.org/maven2/org/example/held-out-artifact/1.0/held-out-artifact-1.0.jar.sha1"
    monkeypatch.setattr(driver, "record_reviewed_programs",               # review S6-007: a failed download too
                        lambda *a: (_ for _ in ()).throw(subprocess.CalledProcessError(22, ["curl", "-sfL", url])))
    assert driver.cli([spec.cve]) == 75


def test_a_failed_dependency_download_stops_a_twin_preparation_resumable(tmp_path, monkeypatch, capsys):
    """Review S6-007: when Maven Central answers HTTP 429 (as on 23 Nov, D-075), fetch_jars' curl fails, and the twin
    driver used to exit 1 on it, which ends the label chain unavailable. A failed download is the network's or the
    server's, never the spec's (the label builder fetched the same coordinates): the command line exits 75 with its
    marker left, naming no coordinate. A failure of any other command still raises."""
    import subprocess
    from lwt.challenges import preparing
    driver, spec, data, _ = _twin_driver(tmp_path, monkeypatch)
    monkeypatch.setattr(driver, "stop_on_signals", lambda: None)            # not in the test's own process
    url = "https://repo1.maven.org/maven2/org/example/held-out-artifact/1.0/held-out-artifact-1.0.jar.sha1"

    def rate_limited(coordinates, dest):
        raise subprocess.CalledProcessError(22, ["curl", "-sfL", url])
    monkeypatch.setattr(driver, "fetch_jars", rate_limited)
    assert driver.cli([spec.cve]) == 75
    err = capsys.readouterr().err
    assert "prepare_twins.py: a compile dependency could not be downloaded (curl exited 22); resumable (exit 75)" in err
    assert "held-out-artifact" not in err and preparing(data / "data" / "challenges", spec.cve, "twins").exists()
    monkeypatch.setattr(driver, "fetch_jars", lambda *a: (_ for _ in ()).throw(subprocess.CalledProcessError(
        1, ["javac", "-d", "out"])))
    with pytest.raises(subprocess.CalledProcessError):
        driver.cli([spec.cve])


def test_what_leaves_a_preparation_resumable(monkeypatch):    # review S6-007
    """The machine's storage, a compile dependency's download (curl) and the mirror's download of a Maven wrapper
    distribution (urllib, lwt.codeql_runner.install_wrapper_distribution) leave a preparation resumable; any other
    failure does not."""
    import errno
    import importlib.util
    import subprocess
    import urllib.error
    scripts = Path(__file__).parents[1] / "scripts"
    monkeypatch.syspath_prepend(str(scripts))
    driver_spec = importlib.util.spec_from_file_location("prepare_challenges", scripts / "prepare_challenges.py")
    driver = importlib.util.module_from_spec(driver_spec)
    driver_spec.loader.exec_module(driver)
    assert driver.resumable(OSError(errno.ENOSPC, "No space left on device")).startswith(
        "the machine's storage failed: ")
    assert driver.resumable(subprocess.CalledProcessError(7, ["curl", "-sfL", "https://x/a.jar"])) == (
        "a compile dependency could not be downloaded (curl exited 7)")         # e.g. the server cannot be reached
    too_many = urllib.error.HTTPError("https://mirror/maven2/x.zip", 429, "Too Many Requests", None, None)
    assert driver.resumable(too_many) == ("a download from the Maven mirror failed (HTTPError: HTTP Error 429: Too "
                                          "Many Requests)")
    assert driver.resumable(TimeoutError("The read operation timed out")).startswith("a download from the Maven mirror")
    assert driver.resumable(subprocess.CalledProcessError(1, ["javac"])) is None
    assert driver.resumable(ValueError("a defect")) is None
