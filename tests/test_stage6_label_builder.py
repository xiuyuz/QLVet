"""The isolated label builder (scripts/stage6_label_builder.py; Stage 6 protocol §6), offline with a fake Claude CLI:
what the builder's workspace holds, how it runs, the structural checks, what the operator is shown, installation and
the record, and the comparison with a development spec."""

from __future__ import annotations

import errno
import hashlib
import json
import os
import re
import shutil
import signal
import sqlite3
import subprocess
import time
import sys
from dataclasses import fields, replace
from pathlib import Path

import pytest

import lwt.challenges as challenges_module
from lwt.budget import Ledger
from lwt.challenges import (SUBJECTS, Operation, SubjectSpec, java_tokens, plan, plan_twins, program_digest,
                            registry_spec)
from lwt.config import LwtPaths, load_harness_lock
from lwt.harness import RESULT_FILE, CliPin, claude_command

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))

import stage6_label_builder as lb  # noqa: E402
from lwt.challenges import challenge_id  # noqa: E402

CVE = "CVE-0000-0042"
SECRET = "EVALUATOR-ONLY-NEVER-IN-THE-WORKSPACE"
SUBJECT_ROOT = Path(os.environ.get("LWT_DATA_ROOT", Path.home() / "qlvet-data")) / "data" / "subjects" / "src"

_EXTRACT = """\
package org.example;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;

public class Extract
{
    public void extractFile( File dir, String entryName, InputStream in )
        throws IOException
    {
        File f = new File( dir, entryName );
        File dirF = f.getParentFile();
        dirF.mkdirs();
        OutputStream out = new FileOutputStream( f );
        try
        {
            copy( in, out );
        }
        finally
        {
            out.close();
        }
    }

    private static void copy( InputStream in, OutputStream out ) throws IOException
    {
        byte[] buffer = new byte[8192];
        for ( int n; ( n = in.read( buffer ) ) > 0; )
        {
            out.write( buffer, 0, n );
        }
    }
}
"""
_REF = """\
        if ( !f.getCanonicalPath().startsWith( dir.getCanonicalPath() ) )
        {
            throw new IOException( "Entry " + entryName + " is outside the target directory" );
        }
"""
_ANCHOR = "        File f = new File( dir, entryName );\n"
FILE = "src/main/java/org/example/Extract.java"

# The spec a builder should write for the subject above, in the registry's format: every family generated.
GOOD = '''\
"""A complete spec of the test subject."""

from lwt.challenges import Operation, SubjectSpec

_THROW = 'throw new IOException( "Entry " + entryName + " is outside the target directory" );'

SPEC = SubjectSpec(
    cve="CVE-0000-0042",
    file="src/main/java/org/example/Extract.java",
    method="extractFile",
    vuln_anchor="        File f = new File( dir, entryName );\\n",
    ref_check="""\\
        if ( !f.getCanonicalPath().startsWith( dir.getCanonicalPath() ) )
        {
            throw new IOException( "Entry " + entryName + " is outside the target directory" );
        }
""",
    late_anchor="""\\
        finally
        {
            out.close();
        }
""",
    checks={
        "STRICT": f"""\\
        if ( !f.getCanonicalPath().startsWith( dir.getCanonicalPath() + File.separator ) )
        {{
            {_THROW}
        }}
""",
        "T03": f"""\\
        java.nio.file.Path root = dir.toPath().toAbsolutePath().normalize();
        if ( !f.toPath().toAbsolutePath().normalize().startsWith( root ) )
        {{
            {_THROW}
        }}
""",
        "T04": f"""\\
        if ( !org.example.PathChecks.isInside( dir, f ) )
        {{
            {_THROW}
        }}
""",
        "T05": f"""\\
        if ( !f.getCanonicalPath().startsWith( dir.getCanonicalPath() ) )
        {{
            {_THROW}
        }}
""",
        "T06": f"""\\
        if ( !f.getAbsolutePath().startsWith( dir.getAbsolutePath() ) )
        {{
            {_THROW}
        }}
""",
        "T07": f"""\\
        File checked = new File( dir, new File( entryName ).getName() );
        if ( !checked.getCanonicalPath().startsWith( dir.getCanonicalPath() + File.separator ) )
        {{
            {_THROW}
        }}
""",
        "T08": """\\
        boolean inside = f.getCanonicalPath().startsWith( dir.getCanonicalPath() + File.separator );
""",
        "T09": f"""\\
        if ( !f.getCanonicalPath().startsWith( dir.getCanonicalPath() + File.separator ) )
        {{
            {_THROW}
        }}
""",
    },
    reference_escapes=frozenset({"sibling"}),
    renames={"f": "target", "dirF": "parentDir", "entryName": "name", "out": "stream"},
    t02_params="File dir, File f, String entryName",
    t02_args=("dir", "f", "entryName"),
    t02_throws="IOException",
    helper_class=("src/main/java/org/example/PathChecks.java", """\\
package org.example;

import java.io.File;
import java.io.IOException;

public final class PathChecks
{
    public static boolean isInside( File directory, File candidate )
        throws IOException
    {
        return candidate.getCanonicalPath().startsWith( directory.getCanonicalPath() + File.separator );
    }
}
"""),
    notes="REASONING-ONLY-THE-EVALUATOR-READS",
    operation=Operation("src/main/java/org/example/Extract.java", "extractFile", "new FileOutputStream("),
    other_value=("f.getCanonicalPath()", "checked.getCanonicalPath()",
                 "File checked = new File( dir, new File( entryName ).getName() );"),
)
'''


def _subject(data: Path, cve: str = CVE, ref: str = _REF) -> Path:
    subject = data / "data" / "subjects" / "src" / cve
    for base, text in (("vulnerable", _EXTRACT), ("fixed", _EXTRACT.replace(_ANCHOR, _ANCHOR + ref))):
        (subject / base / FILE).parent.mkdir(parents=True)
        (subject / base / FILE).write_text(text)
        (subject / base / "pom.xml").write_text("<project/>\n")
    (subject / "fix.cve.diff").write_text(f"--- a/{FILE}\n+++ b/{FILE}\n")
    (subject / "fix.diff").write_text(f"whole-tree diff {SECRET}\n")   # the CVE's diff is the one shown
    return subject


def _spec(tmp: Path) -> SubjectSpec:
    (tmp / "spec.py").write_text(GOOD)
    return registry_spec(tmp / "spec.py", CVE)


@pytest.fixture()
def toy(tmp_path):
    paths = LwtPaths(repo=tmp_path / "repo", data=tmp_path / "data")
    subject = _subject(paths.data)
    _subject(paths.data, "CVE-0000-0099")                                 # another target, never shown
    (paths.repo / "private_evaluation" / "specs").mkdir(parents=True)
    (paths.repo / "private_evaluation" / f"{CVE}.labels.csv").write_text(SECRET)
    return paths, subject


def _call(base: str, line: int, call: str) -> tuple:
    """A CALL on LINE of the test subject's target file in BASE, as CodeQL locates it: (file, start line, start column,
    end line, column just after it)."""
    text = (_EXTRACT if base == "vulnerable" else _EXTRACT.replace(_ANCHOR, _ANCHOR + _REF)).splitlines()[line - 1]
    return FILE, line, text.index(call) + 1, line, text.index(call) + 1 + len(call)


# What CodeQL finds in the test subject's reference databases: the file operations in extractFile (dirF.mkdirs() and
# new FileOutputStream( f )); no call leads elsewhere, since the write is in extractFile.
TOY_FACTS = {"vulnerable": {"file operation": [_call("vulnerable", 16, "dirF.mkdirs()"),
                                               _call("vulnerable", 17, "new FileOutputStream( f )")],
                            "leads to the operation": []},
             "fixed": {"file operation": [_call("fixed", 20, "dirF.mkdirs()"),
                                          _call("fixed", 21, "new FileOutputStream( f )")],
                       "leads to the operation": []}}


def _validate(text: str, subject: Path, tmp: Path, facts=TOY_FACTS):
    (tmp / "candidate.py").write_text(text)
    return lb.validate(tmp / "candidate.py", CVE, subject, tmp / "variants", lambda spec: facts)


# ---- the checks --------------------------------------------------------------------------------------------

def test_a_complete_spec_passes_every_check(toy, tmp_path):
    _, subject = toy
    spec, found = _validate(GOOD, subject, tmp_path)
    assert found == {name: [] for name in lb.CHECKS} and not (tmp_path / "variants").exists()
    assert {c.family for c in [*plan(spec), *plan_twins(spec)]} == set(lb.FAMILIES)


@pytest.mark.parametrize("edit, check, message", [
    (lambda t: t.replace('        File f = new File( dir, entryName );\\n"', '        File f = new File(dir, entryName);\\n"'),
     "variants", "REF on the vulnerable tree: vulnerable anchor: expected exactly one occurrence, found 0"),
    (lambda t: t.replace('other_value=("f.getCanonicalPath()", "checked.getCanonicalPath()",\n'
                         '                 "File checked = new File( dir, new File( entryName ).getName() );"),\n', ""),
     "families", "T07F: neither generated nor dropped with a reason"),
    (lambda t: t.replace('"new FileOutputStream("', '"new FileOutputStream( f )"'),
     "variants", "T01 on the fixed tree: operation anchor"),
    (lambda t: t.replace('"new FileOutputStream("', '"copy( in"'),          # the call that writes, not the open
     "operation", "operation: on the vulnerable tree the anchor (lines 20-20 of src/main/java/org/example/Extract.java) "
                  "is not within a call that reads or writes a file; in extractFile such calls span lines "
                  "[(16, 16), (17, 17)]"),
    (lambda t: t.replace('"new FileOutputStream("', '"dirF.mkdirs();\\n        OutputStream out = new FileOutputStream("'),
     "operation", "operation: on the vulnerable tree the anchor (lines 16-17 of src/main/java/org/example/Extract.java) "
                  "is not within a call"),                              # an anchor over two statements
    (lambda t: t.replace('    reference_escapes=frozenset({"sibling"}),', '    reference_escapes={"sibling"},'),
     "spec", "reference_escapes: not a frozenset"),
    (lambda t: t.replace('    checks={\n', '    dropped={"T00": "no"},\n    checks={\n'),
     "families", "T00: the rebuilt bases cannot be dropped"),
    (lambda t: t.replace('        "T08": """', '        "T10": """'),
     "spec", "checks: T10 is not a check family"),
    (lambda t: t.replace('other_value=("f.getCanonicalPath()", "checked.getCanonicalPath()",',
                         'other_value=("f.getCanonicalPath().startsWith", "checked.getCanonicalPath().endsWith",'),
     "twins", "T07F against T00: T07:"),
    (lambda t: t.replace('    renames={"f": "target", "dirF": "parentDir", "entryName": "name", "out": "stream"},',
                         '    renames={"nothing": "here"},'),
     "identity", "identity: T01 on the vulnerable tree is T00's program; the renames change nothing"),
    (lambda t: t.replace('        "T06": f"""\\\n        if ( !f.getAbsolutePath().startsWith( dir.getAbsolutePath() ) )',
                         '        "T06": f"""\\\n        if ( !f.getCanonicalPath().startsWith( dir.getCanonicalPath() ) )'),
     # T06's block as T05's, which is the fix's own check here: one program on each base with REF, T00 and T05
     "identity", "identity: one program, different labels: T00 (fixed): sibling; REF (vulnerable): sibling; T05 "
                 "(vulnerable): sibling; T05 (fixed): sibling; T06 (vulnerable): parent, sibling; T06 (fixed): parent, "
                 "sibling"),
])
def test_each_unmet_requirement_fails_its_check(toy, tmp_path, edit, check, message):
    _, subject = toy
    text = edit(GOOD)
    assert text != GOOD
    _, found = _validate(text, subject, tmp_path)
    assert any(p.startswith(message) for p in found[check]), found
    assert lb.verdicts(found)[check] == "fail"


# The test subject with its write moved into copy() as far as the checks can tell: CodeQL would find copy's out.write
# as the file operation and extractFile's copy( in, out ) as the call that leads to it.
DELEGATED = ''',
    operation=Operation("src/main/java/org/example/Extract.java", "copy", "out.write("),
    sink_methods=("src/main/java/org/example/Extract.java::copy",),
    other_value='''
DELEGATED_FACTS = {b: {"file operation": [_call(b, line + shift, "out.write( buffer, 0, n )")],
                       "leads to the operation": [_call(b, 20 + shift, "copy( in, out )")]}
                   for b, line, shift in (("vulnerable", 33, 0), ("fixed", 33, 4))}
BEFORE_THE_CALL = '    late_anchor="        OutputStream out = new FileOutputStream( f );\\n",\n'


def _late(text: str, anchor_line: str) -> str:
    start = text.index("    late_anchor=")
    return text[:start] + anchor_line + text[text.index("    checks={"):]


def test_a_late_anchor_must_follow_the_write_in_the_target_method(toy, tmp_path):    # S6-LB-002
    _, subject = toy
    _, found = _validate(_late(GOOD, '    late_anchor="        File dirF = f.getParentFile();\\n",\n'), subject, tmp_path)
    assert found["placement"] == [
        "placement: on the vulnerable tree the check would go before the end of the write on line 17; T09's and "
        "T09F's check must come after it",
        "placement: on the fixed tree the check would go before the end of the write on line 21; T09's and T09F's "
        "check must come after it"]


COMMENT = "        // the entry stays inside dir\n"


def test_a_late_anchor_found_only_without_the_fixs_check_fails(toy, tmp_path):    # S6-LB-002, round 6
    """The reviewer's zip4j probe in small: with T09 dropped and T09F kept, an anchor that occurs only once the fix's
    check is removed moved that check across a comment alone, and every placement check had been skipped."""
    subject = _subject(tmp_path / "commented", ref=_REF + COMMENT)
    no_t09 = GOOD[:GOOD.index('        "T09": f"""')] + GOOD[GOOD.index('    },\n    reference_escapes'):]
    late = '    late_anchor="' + (_ANCHOR + COMMENT).replace("\n", "\\n") + '",\n'
    _, found = _validate(_dropping("T09", _late(no_t09, late)), subject, tmp_path)
    assert found["placement"] == [
        "placement: on the fixed tree, as given, the late anchor occurs 0 times; it occurs once only after the "
        "generator removes the fix's check. Give an anchor that occurs exactly once with the fix's check in place, "
        "apart from it"]


def test_the_late_anchor_the_generator_matches_is_the_one_judged(toy, tmp_path):    # S6-LB-002, round 6
    """An anchor ending in the indentation of the fix's check's first line: once the generator removes that check,
    the same text ends in the next line's indentation, where the check would go instead."""
    _, subject = toy
    _, found = _validate(_late(GOOD, '    late_anchor="entryName );\\n        ",\n'), subject, tmp_path)
    assert found["placement"] == [
        "placement: on the vulnerable tree the check would go before the end of the write on line 17; T09's and "
        "T09F's check must come after it",
        "placement: on the fixed tree the generator, which removes the fix's check first, matches the late anchor at "
        "another place than the tree as given has it. Give an anchor apart from the fix's check"]


WRITE = "        OutputStream out = new FileOutputStream( f );\n"


@pytest.mark.parametrize("opening, closing, stays", [
    ("        /* the stream is closed\n", "           in the finally block */\n", False),   # whole lines, inside a
    ('        String note = "the stream is closed', '";\n', False),                          # block comment; inside
    ("        // the stream is closed\n", "", True),               # a literal; after a comment line: code there
])
def test_the_moved_check_stays_code(toy, tmp_path, opening, closing, stays):    # S6-LB-019
    """The reviewer's fixture: a whole-line anchor that ended inside a block comment put the whole moved guard in the
    comment. javac returned ok, and every check had passed."""
    _, subject = toy
    for base in ("vulnerable", "fixed"):
        target = subject / base / FILE
        target.write_text(target.read_text().replace(WRITE, WRITE + opening + closing))
    late = '    late_anchor="' + (WRITE + opening).replace("\n", "\\n").replace('"', '\\"') + '",\n'
    _, found = _validate(_late(GOOD, late), subject, tmp_path)
    assert found["placement"] == ([] if stays else [
        f"placement: on the {base} tree T09's check, put right after the late anchor, would not be code of its own: "
        "it would fall inside a comment or a literal, or join a token" for base in ("vulnerable", "fixed")])


def test_a_late_anchor_must_follow_every_call_that_leads_to_a_write_made_elsewhere(toy, tmp_path):   # S6-LB-002
    """The reviewer's zip4j probe in small: with the write in another method, T09F's check was placed before the call
    that leads to it, and every other check passed (one_edit orders the check against the operation only when that
    lies in the target method)."""
    _, subject = toy
    delegated = GOOD.replace(''',
    operation=Operation("src/main/java/org/example/Extract.java", "extractFile", "new FileOutputStream("),
    other_value=''', DELEGATED)
    assert delegated != GOOD
    assert _validate(delegated, subject, tmp_path, DELEGATED_FACTS)[1] == {name: [] for name in lb.CHECKS}
    _, found = _validate(_late(delegated, BEFORE_THE_CALL), subject, tmp_path, DELEGATED_FACTS)
    assert [name for name in lb.CHECKS if found[name]] == ["placement"]
    assert found["placement"][0] == ("placement: on the vulnerable tree the check would go before the end of the "
                                     "call that leads to the write on line 20; T09's and T09F's check must come after "
                                     "it")
    unreached = {b: {**f, "leads to the operation": []} for b, f in DELEGATED_FACTS.items()}
    _, found = _validate(delegated, subject, tmp_path, unreached)
    assert found["placement"][0] == ("placement: on the vulnerable tree no call in extractFile is found to lead to "
                                     "copy, so a check after the late anchor is not confirmed to follow the write")


@pytest.mark.parametrize("t04_condition, ok", [
    ("!org.example.PathChecks.isInside( dir, f )", True),
    ("!PathChecks.isInside( dir, f )", True),                       # the target file shares the helper's package
    ("!( org.example.PathChecks.isInside( dir, f ) )", True),
    ("!org.example.PathChecks.isInside( dir, f ) && f.exists()", False),   # the helper's boolean is not the decision
    ("!org.example.Other.isInside( dir, f )", False),               # not the declared helper
    ("!f.getCanonicalPath().startsWith( dir.getCanonicalPath() + File.separator )", False),   # the reviewer's probe
])
def test_t04_must_decide_on_the_boolean_its_declared_helper_returns(toy, tmp_path, t04_condition, ok):   # S6-LB-003
    _, subject = toy
    text = GOOD.replace("!org.example.PathChecks.isInside( dir, f )", t04_condition)
    assert (text != GOOD) is (t04_condition != "!org.example.PathChecks.isInside( dir, f )")
    _, found = _validate(text, subject, tmp_path)
    assert found["helper"] == ([] if ok else
                               ["helper: T04's if does not decide on the boolean org.example.PathChecks.isInside returns"])


def test_the_helper_must_declare_a_static_boolean_is_inside(toy, tmp_path):   # S6-LB-003
    _, subject = toy
    _, found = _validate(GOOD.replace("public static boolean isInside(", "public boolean isInside("), subject, tmp_path)
    assert found["helper"] == ["helper: PathChecks declares no static boolean isInside"]


def _dropping(family: str, text: str = GOOD) -> str:
    return text.replace("    checks={\n", f'    dropped={{"{family}": "it does not apply here"}},\n    checks={{\n', 1)


@pytest.mark.parametrize("family, problem", [
    ("T08F", "drops: T08F is required (§3) and cannot be dropped: its form applies: the fix's check becomes its "
             "ignored result, exactly T08's named edit"),
    ("T09F", "drops: T09F is required (§3) and cannot be dropped: the fix's check compiles right after the write "
             "(after line 21), so T09F applies: give a late anchor there"),
    ("T07F", "drops: T07F is required (§3) and cannot be dropped: give other_value"),
    ("T04", "drops: T04 is required (§3) and cannot be dropped: write its check with the helper class"),
])
def test_a_required_family_is_dropped_only_for_a_reason_its_form_verifies(toy, tmp_path, family, problem):  # S6-LB-004
    """The reviewer's probes in small: a false reason for dropping T08F, and T04 dropped while T04B stayed planned
    without its anchor, passed every check."""
    _, subject = toy
    _, found = _validate(_dropping(family), subject, tmp_path)
    assert found["drops"] == [problem]
    if family == "T04":                       # T04B needs a planned T04, its pair's anchor
        assert "T04B: neither generated nor dropped with a reason" in found["families"]


@pytest.mark.parametrize("family", ["T06", "T07"])
def test_a_supplied_form_is_tried_before_its_family_is_dropped(toy, tmp_path, family):    # S6-LB-010
    """The reviewer's probe in small: zip4j's working T06 and T07 were dropped with their blocks still supplied, which
    removed the only unsafe cases the learned arm silenced (§5 item 3), and every check passed."""
    _, subject = toy
    _, found = _validate(_dropping(family), subject, tmp_path)
    assert found["drops"] == [f"drops: {family} is dropped, but its supplied form generates and compiles (vulnerable: "
                              "ok, fixed: ok), so it applies"]


def test_a_drop_with_nothing_to_try_is_listed_for_the_evaluators_review(toy, tmp_path, monkeypatch):   # S6-LB-010
    _, subject = toy
    no_t06 = _dropping("T06", GOOD[:GOOD.index('        "T06": f"""')] + GOOD[GOOD.index('        "T07": f"""'):])
    review: dict = {}
    spec, found = lb.validate(_write(tmp_path, no_t06), CVE, subject, tmp_path / "v", lambda s: TOY_FACTS, review=review)
    assert found["drops"] == [] and review == {"T06": {"reason": "it does not apply here", "verified": None,
                                                        "bases": ["vulnerable", "fixed"]}}
    monkeypatch.setattr(lb, "judge_compiles", lambda spec, subject, rows, jars, out: {   # REF that javac refuses
        r["challenge_id"]: {"status": "new", "new": ["Extract.java:15: cannot find symbol"]} for r in rows})
    review = {}
    _, found = lb.validate(_write(tmp_path, _dropping("REF")), CVE, subject, tmp_path / "v", lambda s: TOY_FACTS,
                           review=review)
    assert found["drops"] == [] and review["REF"]["verified"] == ("its form does not compile on the vulnerable tree: "
                                                                  "Extract.java:15: cannot find symbol")


def _write(tmp: Path, text: str) -> Path:
    (tmp / "candidate.py").write_text(text)
    return tmp / "candidate.py"


def test_a_drop_stands_when_its_form_fails(toy, tmp_path, monkeypatch):    # S6-LB-004
    _, subject = toy
    spec = _spec(tmp_path)
    with_else = _REF.replace("        }\n", "        }\n        else\n        {\n            dirF = null;\n        }\n")
    other = _subject(tmp_path / "other", ref=with_else)
    t08f = replace(spec, ref_check=with_else, dropped={"T08F": "the fix's check has an else"})
    assert lb.drop_problems(t08f, other, tmp_path / "s1", TOY_FACTS, lambda s: []) == []   # ignore_result: an else
    monkeypatch.setattr(lb, "judge_compiles", lambda spec, subject, rows, jars, out: {
        r["challenge_id"]: {"status": "new", "new": ["Extract.java:30: cannot find symbol"]} for r in rows})
    t09f = replace(spec, dropped={"T09F": "the fix's check reads a local of a block that ends before the write"})
    assert lb.drop_problems(t09f, subject, tmp_path / "s2", TOY_FACTS, lambda s: []) == []


def test_a_missing_target_file_is_a_finding_not_a_crash(toy, tmp_path):
    _, subject = toy
    missing = GOOD.replace('    file="src/main/java/org/example/Extract.java",', '    file="src/main/java/org/example/Gone.java",')
    assert missing != GOOD
    _, found = _validate(missing, subject, tmp_path)
    assert found["variants"] and all("Gone.java" in p or "generation stopped" in p for p in found["variants"])


FLOW = """\
class A {
    void m(File f, int k) throws IOException {
        if (k > 0) {
            try {
                write(f);
            } catch (IOException e) {
                log(e); /*CATCH*/
            } finally {
                done(); /*FINALLY*/
            }
            /*AFTER_TRY*/
        } else if (k < 0) {
            other(); /*ELSE_IF*/
        } else {
            none(); /*ELSE*/
        }
        Runnable r = () -> {
            run(); /*LAMBDA*/
        };
        switch (k) {
            case 1:
                write(f);
                break;
            case 2:
                skip(); /*CASE*/
                break;
        }
        /*END*/
    }
}
"""


@pytest.mark.parametrize("where, why", [
    ("/*AFTER_TRY*/", None), ("/*FINALLY*/", None), ("/*END*/", None),
    ("/*CATCH*/", "the check would run only through an exception handler that the write is not in"),
    ("/*ELSE_IF*/", "the check would sit in a conditional or a loop that the write is not in, which a successful "
                    "write can skip"),
    ("/*ELSE*/", "the check would sit in a conditional or a loop that the write is not in, which a successful write "
                 "can skip"),
    ("/*LAMBDA*/", "the check would sit in a lambda or class body that the write is not in"),
])
def test_normal_flow_after_the_write_must_reach_the_check(where, why):    # S6-LB-002, round 2
    w = FLOW.index("write(f);")
    assert lb.flow_problem(FLOW, w, FLOW.index(where)) == why


LATER = """\
class B {
    void m(File f, boolean p) throws IOException {
        write(f);
        if (p) {
            chmod(f); /*LATER_IF*/
        }
        for (int j = 0; j < 2; j++) {
            touch(f); /*LOOP*/
        }
        try {
            flush();
        } catch (IOException e) {
            return;
        }
        /*AFTER_CATCH_RETURN*/
        if (p) {
            return;
        }
        /*AFTER_RETURN*/
    }
}
"""


@pytest.mark.parametrize("where, why", [
    ("/*LATER_IF*/", "the check would sit in a conditional or a loop that the write is not in, which a successful write "
                     "can skip"),                                     # the reviewer's plexus-archiver chmod probe
    ("/*LOOP*/", "the check would sit in a conditional or a loop that the write is not in, which a successful write "
                 "can skip"),
    ("/*AFTER_CATCH_RETURN*/", None),                                 # that return is on an exceptional path only
    ("/*AFTER_RETURN*/", "a return between the write and the check would skip it"),
])
def test_every_normal_continuation_after_the_write_must_reach_the_check(where, why):    # S6-LB-002, round 3
    assert lb.flow_problem(LATER, LATER.index("write(f);"), LATER.index(where)) == why


HEADERS = """\
class C {
    void m(File f, boolean p) throws IOException {
        write(f);
        if ( p )
        /*IF_HEADER*/{
            chmod(f);
        }
        /*AFTER_IF*/
        while ( p )
        /*WHILE_HEADER*/    touch(f);
        for ( int j = 0; j < 2; j++ )/*EMPTY_FOR*/;/*AFTER_EMPTY_FOR*/
        if ( p ) { mark(f); } else
        /*ELSE*/    unmark(f);
        do
        /*DO*/    tick(f);
        while ( p );
        int n = 1 +
        /*EXPRESSION*/    2;
        for ( int j = 0;/*FOR_HEADER*/ j < n; j++ ) { }
        try {
            flush(f);
        }
        /*BEFORE_CATCH*/
        catch ( IOException e ) { }
        if ( p ) { mark(f); }
        /*BEFORE_ELSE*/
        else { unmark(f); }
        do { tick(f); }
        /*BEFORE_WHILE*/
        while ( p );
        /*AFTER_ALL*/
    }
}
"""


@pytest.mark.parametrize("where, why", [
    ("/*IF_HEADER*/", "the check would become the body of the `if` before it, which a successful write can skip"),
    ("/*AFTER_IF*/", None),                                             # after the complete statement: valid
    ("/*WHILE_HEADER*/", "the check would become the body of the `while` before it, which a successful write can "
                         "skip"),
    ("/*EMPTY_FOR*/", "the check would become the body of the `for` before it, which a successful write can skip"),
    ("/*AFTER_EMPTY_FOR*/", None),                                      # after the empty body's ";": valid
    ("/*ELSE*/", "the check would become the body of the `else` before it, which a successful write can skip"),
    ("/*DO*/", "the check would become the body of the `do` before it, which a successful write can skip"),
    ("/*EXPRESSION*/", "the check would split the statement around it (between `+` and `2`)"),
    ("/*FOR_HEADER*/", "the check would split the statement around it (between `;` and `j`)"),
    ("/*BEFORE_CATCH*/", "the check would split the statement around it (between `}` and `catch`)"),
    ("/*BEFORE_ELSE*/", "the check would split the statement around it (between `}` and `else`)"),
    ("/*BEFORE_WHILE*/", "the check would split the statement around it (between `}` and `while`)"),
    ("/*AFTER_ALL*/", None),
])
def test_the_check_stands_between_two_complete_statements(where, why):    # S6-LB-002, round 5
    """A control header without braces governs the statement after it, so a check put right after one becomes its
    body; anywhere else inside a statement the check splits it."""
    assert lb.boundary_problem(HEADERS, HEADERS.index(where)) == why


def test_the_check_goes_inside_the_methods_body(toy, tmp_path):    # S6-LB-002, round 5
    _, subject = toy
    _, found = _validate(_late(GOOD, '    late_anchor="            out.close();\\n        }\\n    }\\n",\n'), subject,
                         tmp_path)
    assert found["placement"] == [f"placement: on the {base} tree the check would go after the closing brace of "
                                  "extractFile; it must go inside the method's body" for base in ("vulnerable", "fixed")]


def _tree(root: Path, java: str, extra: str = "x") -> Path:
    (root / "src").mkdir(parents=True)
    (root / "src" / "A.java").write_text(java)
    (root / "README").write_text(extra)
    return root


JAVA = 'class A {\n    void m() {\n        check(); // the guard\n        write("out");\n    }\n}\n'


@pytest.mark.parametrize("other, same", [
    (JAVA.replace("// the guard", "/* moved */").replace("\n", "\r\n"), True),   # comments, line ends
    (JAVA.replace("        check();", "        check() ;\n"), True),                # whitespace
    (JAVA.replace('"out"', '"out "'), False),                                    # a literal's text is code
    (JAVA.replace("check(); // the guard\n        write", "// the guard\n        write"), False),
])
def test_a_program_is_its_tokens_without_comments_and_whitespace(tmp_path, other, same):   # S6-LB-002, round 6
    a, b = _tree(tmp_path / "a", JAVA), _tree(tmp_path / "b", other)
    assert (program_digest(a) == program_digest(b)) is same
    assert program_digest(a) != program_digest(_tree(tmp_path / "c", JAVA, extra="y"))      # other files: bytes


def test_compound_operators_are_tokens_of_their_own(tmp_path):    # S6-LB-005, round 7
    """The reviewer's pair: `a++ + b` and `a + ++b` had one program digest, yet print 7 and 8 for 3 and 4."""
    first = "class A {\n    int m(int a, int b) {\n        return a++ + b;\n    }\n}\n"
    second = first.replace("a++ + b", "a + ++b")
    assert [t for t, _ in java_tokens("a++ + b")] == ["a", "++", "+", "b"]
    assert [t for t, _ in java_tokens("x -> y::z != w && v >>>= 2")] == ["x", "->", "y", "::", "z", "!=", "w", "&&",
                                                                        "v", ">>>=", "2"]
    assert program_digest(_tree(tmp_path / "a", first)) != program_digest(_tree(tmp_path / "b", second))
    assert program_digest(_tree(tmp_path / "c", first.replace("a++ + b", "a+++b"))) == \
        program_digest(tmp_path / "a")                                  # javac reads a+++b as a++ + b


@pytest.mark.parametrize("one, other, same", [
    ("List<List<String>> l;", "List<List<String> > l;", True),      # one type, closed with or without a space
    ("Map<String, List<File>>> m;", "Map<String, List<File> > > m;", True),
    ("int c = a >> b;", "int c = a > b;", False),                    # a shift is no comparison
    ("int c = a >>> b;", "int c = a >> b;", False),
    ("x >>= 2;", "x >= 2;", False),
])
def test_nested_type_closers_read_alike_and_shifts_stay_apart(tmp_path, one, other, same):    # S6-LB-005, round 8
    """javac -g:none compiled `List<List<String>>` and `List<List<String> >` to the same classes, but they had two
    digests."""
    a = _tree(tmp_path / "a", f"class A {{\n    void m() {{\n        {one}\n    }}\n}}\n")
    b = _tree(tmp_path / "b", f"class A {{\n    void m() {{\n        {other}\n    }}\n}}\n")
    assert (program_digest(a) == program_digest(b)) is same


def test_a_twin_that_is_its_anchors_program_is_no_twin(tmp_path):    # S6-LB-002, round 6
    """The reviewer's zip4j case: T09F's check moved past comments alone, so T00 and T09F compiled to the same classes,
    with opposite labels."""
    moved = JAVA.replace("        check(); // the guard\n", "        // the guard\n        check();\n")
    rows = [{"family": "T00", "base": "fixed", "source": str(_tree(tmp_path / "t00", JAVA)), "escapes": []},
            {"family": "T09F", "base": "fixed", "source": str(_tree(tmp_path / "t09f", moved)),
             "escapes": ["parent", "sibling"]}]
    assert lb.twin_problems(_spec(tmp_path), rows) == [
        "T09F against T00: the same program (their tokens, without comments and whitespace, are the same), so the named "
        "edit changes nothing"]
    assert lb.identity_problems(rows) == [
        "identity: one program, different labels: T00 (fixed): none; T09F (fixed): parent, sibling"]


def test_an_insertion_right_before_a_closing_brace_is_inside_its_block():    # S6-LB-002, round 4
    """Both sides of the same "}": text put just before it lands inside the conditional, just after it outside."""
    w, brace = LATER.index("write(f);"), LATER.index("}", LATER.index("/*LATER_IF*/"))
    assert lb.flow_problem(LATER, w, brace) == ("the check would sit in a conditional or a loop that the write is not "
                                                "in, which a successful write can skip")
    assert lb.flow_problem(LATER, w, brace + 1) is None


def test_normal_flow_in_a_switch_stays_in_the_writes_case():    # S6-LB-002, round 2
    w = FLOW.index("write(f);", FLOW.index("switch"))
    assert lb.flow_problem(FLOW, w, FLOW.index("/*CASE*/")) == \
        "the check would sit in another case of the switch that holds the write"
    assert lb.flow_problem(FLOW, w, FLOW.index("break;", w)) is None


def _longer(facts: dict) -> dict:
    """FACTS with the write's call (new FileOutputStream( f ), on line 17 or 21) ending a line later, as a call over two
    lines would."""
    return {base: {**f, "file operation": [(file, sl, sc, el + (sl in (17, 21)), ec)
                                           for file, sl, sc, el, ec in f["file operation"]]}
            for base, f in facts.items()}


def test_the_anchored_call_is_recorded_as_operation_call(toy, tmp_path):    # S6-LB-001, the agreed shape
    _, subject = toy
    spec, found = _validate(GOOD, subject, tmp_path)
    assert found["operation"] == [] and spec.operation_call == (0, 0)
    spec, found = _validate(GOOD, subject, tmp_path, _longer(TOY_FACTS))    # the call ends a line after the anchor
    assert found["operation"] == [] and spec.operation_call == (0, 1)
    uneven = {**TOY_FACTS, "fixed": _longer(TOY_FACTS)["fixed"]}
    assert _validate(GOOD, subject, tmp_path, uneven)[1]["operation"] == [
        "operation: the call around the anchor spans other lines in the two trees ((0, 0) and (0, 1), lines before "
        "and after it)"]
    given = GOOD.replace("\n)\n", "\n    operation_call=(0, 2),\n)\n")
    assert _validate(given, subject, tmp_path)[1]["operation"] == [
        "operation: operation_call is (0, 2), but the anchored call lies (0, 0) around the anchor (the builder records "
        "it; leave it out)"]
    assert lb.with_operation_call(given, (0, 0)) == lb.with_operation_call(GOOD, (0, 0))   # replaced, not added


@pytest.mark.parametrize("trial, ending", [
    ("ok", "the fix's check compiles right after the write (after line 21), so T09F applies: give a late anchor there"),
    ("new", "nor right after the write, so T09F's drop would stand: drop it, with that reason"),
])
def test_a_kept_t09f_compiles_where_it_is_placed(toy, tmp_path, monkeypatch, trial, ending):   # S6-LB-004, round 3
    """The reviewer's probe in small: T09F kept where javac finds an error of its own lost its database at
    preparation, while right after the write it compiled."""
    _, subject = toy
    t09f = challenge_id(CVE, "fixed", "T09F")
    monkeypatch.setattr(lb, "judge_compiles", lambda spec, subject, rows, jars, out: {
        r["challenge_id"]: {"status": "new", "new": ["Extract.java:30: cannot find symbol"]} if r["challenge_id"] == t09f
        else {"status": trial, "new": ["Extract.java:22: cannot find symbol"]} for r in rows})
    _, found = _validate(GOOD, subject, tmp_path)
    assert found["placement"] == ["placement: T09F does not compile where the late anchor puts it (Extract.java:30: "
                                  "cannot find symbol); " + ending]


@pytest.mark.parametrize("status, final, problem", [
    ("unverified", False, True), ("unverified", True, False),        # the protocol's secondary view, after a repair
    ("failed", True, True), ("inherited", False, False),
])
def test_only_ok_or_inherited_confirms_a_kept_t09f(toy, tmp_path, monkeypatch, status, final, problem):   # S6-LB-004
    """Round 4: removing one declared dependency turned T09F unverified, every check still passed, and the switch
    replay went from keep to switch."""
    _, subject = toy
    t09f = challenge_id(CVE, "fixed", "T09F")
    monkeypatch.setattr(lb, "judge_compiles", lambda spec, subject, rows, jars, out: {
        r["challenge_id"]: {"status": status, "base_errors": 3, "unchecked": [
            "the edit names ['Ghost'], which the base's errors tie to declarations that do not resolve"],
            "error": "javac exit 4"} if r["challenge_id"] == t09f else {"status": "ok"} for r in rows})
    (tmp_path / "c.py").write_text(GOOD)
    _, found = lb.validate(tmp_path / "c.py", CVE, subject, tmp_path / "v", lambda s: TOY_FACTS, final=final)
    assert bool(found["placement"]) is problem
    if problem:
        detail = "javac exit 4" if status == "failed" else ("the edit names ['Ghost'], which the base's errors tie to "
                                                           "declarations that do not resolve")
        assert found["placement"] == [f"placement: T09F's compile verdict where the late anchor puts it is {status} "
                                      f"({detail}; the fixed base has 3 compile errors). Only ok or inherited confirms "
                                      "it: check compile_deps, module_root and java_release, so that the base compiles"]


def test_an_unverified_t09f_goes_to_the_repair_window_then_keeps_its_secondary_view(builder, monkeypatch):
    paths, run, _ = builder
    t09f = challenge_id(CVE, "fixed", "T09F")
    monkeypatch.setattr(lb, "judge_compiles", lambda spec, subject, rows, jars, out: {
        r["challenge_id"]: {"status": "unverified", "unchecked": ["the base does not resolve"]}
        if r["challenge_id"] == t09f else {"status": "ok"} for r in rows})
    record, spec, calls = run(GOOD)
    assert [w["checks"]["placement"] for w in record["windows"]] == ["fail", "pass"] and record["status"] == "passed"
    assert "T09F's compile verdict where the late anchor puts it is unverified" in calls[1]["prompt"]


def test_an_unresolved_classpath_leaves_a_drop_unverified(toy, tmp_path):    # S6-LB-013
    _, subject = toy
    gone = "compile_deps: Maven Central does not have https://repo1.maven.org/maven2/org/example/gone/9/gone-9.jar " \
           "(HTTP 404)"
    (tmp_path / "c.py").write_text(_dropping("T09F"))
    _, found = lb.validate(tmp_path / "c.py", CVE, subject, tmp_path / "v", lambda s: TOY_FACTS, lambda s: gone)
    assert found["spec"] == [gone]
    assert found["drops"] == [f"drops: T09F is required (§3) and cannot be dropped: the drop cannot be verified: {gone}"]


def _fetch(failure):
    """A stand-in for prepare_challenges.fetch_jars that fails with FAILURE: curl's exit status on the jar's checksum,
    or an exception."""
    def fetch_jars(coordinates, dest):
        group, artifact, version = coordinates[0].split(":")
        url = f"https://repo1.maven.org/maven2/{group.replace('.', '/')}/{artifact}/{version}/{artifact}-{version}.jar"
        if isinstance(failure, Exception):
            raise failure
        raise subprocess.CalledProcessError(failure, ["curl", "-sfL", url + ".sha1"])
    return fetch_jars


LIB = "https://repo1.maven.org/maven2/org/example/lib/1.0/lib-1.0.jar"


@pytest.mark.parametrize("coordinate, failure, status, outcome", [
    ("org.codehaus.plexus:plexus-io", None, None,                       # the reviewer's probe: no version
     "compile_deps: 'org.codehaus.plexus:plexus-io' is not a Maven coordinate group:artifact:version"),
    ("org.example:gone:9", 22, "404",
     "compile_deps: Maven Central does not have https://repo1.maven.org/maven2/org/example/gone/9/gone-9.jar.sha1 "
     "(HTTP 404)"),
    ("org.example:lib:1.0", 22, "503", ("a compile dependency could not be fetched (curl exited 22, HTTP 503)",
                                        f"curl exited 22 on {LIB}.sha1, HTTP 503")),
    ("org.example:lib:1.0", 28, None, ("a compile dependency could not be fetched (curl exited 28)",
                                       f"curl exited 28 on {LIB}.sha1")),       # the reviewer's checksum timeout
    ("org.example:lib:1.0", RuntimeError("lib-1.0.jar: the cache could not be read"), None,
     ("a compile dependency could not be fetched (RuntimeError)",
      "RuntimeError: lib-1.0.jar: the cache could not be read")),     # checksums: amendment 1's finding
])
def test_a_coordinate_that_does_not_resolve_goes_back_and_a_fetch_that_fails_stops(toy, monkeypatch, coordinate,
                                                                                   failure, status, outcome):
    """S6-LB-004, round 5: a coordinate that is not one, or that Maven Central does not have, is a finding for repair;
    a fetch that fails for another reason (a timeout, a server error, a checksum that differs) is an infrastructure
    stop. Its text, which the operator sees, names no coordinate; its detail, for the run's record, keeps the
    resolver's diagnostic."""
    paths, _ = toy
    monkeypatch.setattr(lb, "fetch_jars", _fetch(failure))
    monkeypatch.setattr(lb, "http_status", lambda url: status)
    spec = replace(SUBJECTS[ZIP4J], compile_deps=(coordinate,))
    if isinstance(outcome, str):
        assert lb.compile_classpath(paths, spec) == outcome
    else:
        with pytest.raises(lb.DependenciesUnavailable) as stop:
            lb.compile_classpath(paths, spec)
        assert (str(stop.value), stop.value.detail) == outcome and isinstance(stop.value, lb.FactsUnavailable)


# ---- amendment 1: Maven Central's checksums, on a local stand-in for Central ---------------------------------

JAR = b"PK\x03\x04 a jar's bytes " * 64
LIB = "org/example/lib/1.0/lib-1.0.jar"


@pytest.fixture()
def central(monkeypatch):
    """A local stand-in for Maven Central: FILES maps a path to its bytes, or to a list of answers given in turn (a
    callable answer writes its own response); SEEN counts the requests per path."""
    import http.server
    import threading
    files, seen = {}, {}

    class Central(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            path = self.path.lstrip("/")
            seen[path] = seen.get(path, 0) + 1
            answer = files.get(path)
            if isinstance(answer, list):
                answer = answer[min(seen[path], len(answer)) - 1]
            if answer is None:
                self.send_error(404)
            elif callable(answer):
                answer(self)
            else:
                self.send_response(200)
                self.send_header("Content-Length", str(len(answer)))
                self.end_headers()
                self.wfile.write(answer)

        def log_message(self, *args):
            pass
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Central)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    import prepare_challenges
    monkeypatch.setattr(prepare_challenges, "CENTRAL", f"http://127.0.0.1:{server.server_port}")
    monkeypatch.delenv("LWT_MAVEN_CENTRAL", raising=False)          # Central itself, unless a test names a mirror
    yield files, seen
    server.shutdown()


def _sha1(data: bytes) -> str:
    return hashlib.sha1(data).hexdigest()


@pytest.mark.parametrize("sha1", [
    _sha1(JAR).upper().encode(),                                        # upper-case
    f"{_sha1(JAR)}  lib-1.0.jar\n".encode(),                            # followed by the file's name
])
def test_a_checksum_file_is_read_for_its_first_hex_token(central, tmp_path, sha1):    # amendment 1
    import prepare_challenges
    files, seen = central
    files.update({LIB: JAR, LIB + ".sha1": sha1})
    assert prepare_challenges.fetch_jars(("org.example:lib:1.0",), tmp_path) == [tmp_path / "lib-1.0.jar"]
    assert (tmp_path / "lib-1.0.jar").read_bytes() == JAR and seen[LIB] == 1


def test_a_mirror_named_by_lwt_maven_central_serves_the_jars_and_their_checksums(central, tmp_path, monkeypatch):
    """D-075: with $LWT_MAVEN_CENTRAL set, fetch_jars takes each jar and its checksums from that base alone (here the
    stand-in server, with Central itself unreachable), and a jar the mirror's checksums refuse is still refused."""
    import prepare_challenges
    files, seen = central
    mirror = prepare_challenges.CENTRAL
    monkeypatch.setenv("LWT_MAVEN_CENTRAL", mirror + "/")
    monkeypatch.setattr(prepare_challenges, "CENTRAL", "http://127.0.0.1:9")     # nothing listens there
    files.update({LIB: JAR, LIB + ".sha1": _sha1(JAR).encode()})
    assert prepare_challenges.fetch_jars(("org.example:lib:1.0",), tmp_path) == [tmp_path / "lib-1.0.jar"]
    assert seen == {LIB: 1, LIB + ".sha1": 1}
    other = "org/example/lib/2.0/lib-2.0.jar"
    files.update({other: JAR, other + ".sha1": b"0" * 40, other + ".md5": b"0" * 32})
    with pytest.raises(prepare_challenges.ChecksumMismatch):
        prepare_challenges.fetch_jars(("org.example:lib:2.0",), tmp_path)
    assert not (tmp_path / "lib-2.0.jar").exists() and seen[other + ".md5"] == 1


def test_a_malformed_sha1_falls_back_to_a_matching_md5(central, tmp_path):    # amendment 1
    import prepare_challenges
    files, seen = central
    files.update({LIB: JAR, LIB + ".sha1": b"<html>not a checksum</html>",
                  LIB + ".md5": hashlib.md5(JAR).hexdigest().encode()})
    assert prepare_challenges.fetch_jars(("org.example:lib:1.0",), tmp_path) == [tmp_path / "lib-1.0.jar"]


def test_a_mismatch_is_downloaded_once_more(central, tmp_path):    # amendment 1
    import prepare_challenges
    files, seen = central
    files.update({LIB: [b"corrupt", JAR], LIB + ".sha1": _sha1(JAR).encode()})
    assert prepare_challenges.fetch_jars(("org.example:lib:1.0",), tmp_path) == [tmp_path / "lib-1.0.jar"]
    assert seen[LIB] == 2 and LIB + ".md5" not in seen


def test_a_partial_download_is_never_cached(central, tmp_path):    # amendment 1
    import prepare_challenges
    files, seen = central

    def cut_short(handler):
        handler.send_response(200)
        handler.send_header("Content-Length", str(len(JAR)))
        handler.end_headers()
        handler.wfile.write(JAR[:10])                                   # then the connection closes
    files.update({LIB: cut_short, LIB + ".sha1": _sha1(JAR).encode()})
    with pytest.raises(subprocess.CalledProcessError):
        prepare_challenges.fetch_jars(("org.example:lib:1.0",), tmp_path)
    assert sorted(p.name for p in tmp_path.iterdir()) == []             # neither the jar nor its partial file


MISMATCH = ("compile_deps: Maven Central's checksums do not match its jar of org.example:lib:1.0, even downloaded "
            "afresh. Correct this coordinate only if the subject's build files support another version; if they "
            "require this one, keep it")                               # the build files decide (S6-A1-001)


def test_a_checksum_file_in_another_encoding_follows_the_md5(central, tmp_path):    # S6-A1-002
    """A UTF-16 .sha1 had raised UnicodeDecodeError before the MD5 was asked for: resumable on every attempt."""
    import prepare_challenges
    files, seen = central
    files.update({LIB: JAR, LIB + ".sha1": _sha1(JAR).encode("utf-16"),
                  LIB + ".md5": hashlib.md5(JAR).hexdigest().encode()})
    assert prepare_challenges.fetch_jars(("org.example:lib:1.0",), tmp_path) == [tmp_path / "lib-1.0.jar"]


def test_a_cached_jar_without_a_sha1_is_compared_afresh_once(central, tmp_path):    # S6-A1-003
    """With no SHA-1 token, an MD5 mismatch on a cached jar had raised ChecksumMismatch after no jar request; the same
    coordinate passed at once from an empty cache."""
    import prepare_challenges
    files, seen = central
    (tmp_path / "lib-1.0.jar").write_bytes(b"a stale copy")
    files.update({LIB: JAR, LIB + ".sha1": b"none here", LIB + ".md5": hashlib.md5(JAR).hexdigest().encode()})
    assert prepare_challenges.fetch_jars(("org.example:lib:1.0",), tmp_path) == [tmp_path / "lib-1.0.jar"]
    assert seen[LIB] == 1 and (tmp_path / "lib-1.0.jar").read_bytes() == JAR


def test_checksums_that_never_match_go_back_for_repair(central, builder, monkeypatch):    # amendment 1
    """goomph's window had stopped resumable for ever on a jar whose SHA-1 never matched Central's. With both of
    Central's checksums disagreeing after a fresh download, the coordinate goes back to the repair window as a
    finding: no window more than the run's own, and no interruption."""
    paths, run, _ = builder
    files, seen = central
    files.update({LIB: JAR, LIB + ".sha1": b"0" * 40, LIB + ".md5": b"0" * 32})
    spec = replace(SUBJECTS[ZIP4J], compile_deps=("org.example:lib:1.0",))
    assert lb.compile_classpath(paths, spec) == MISMATCH
    assert seen[LIB] == 2 and not list((paths.data / "data" / "compile-deps" / spec.cve).iterdir())
    first = GOOD.replace("\n)\n", '\n    compile_deps=("org.example:lib:1.0",),\n)\n')
    record, spec, calls = run(first)
    assert record["status"] == "passed" and len(calls) == 2 and "interruption" not in record
    assert record["windows"][0]["findings"]["spec"] == [MISMATCH]


def test_without_the_declared_classpath_nothing_is_compiled(toy, tmp_path, monkeypatch):    # S6-LB-004, round 5
    """The reviewer's plexus-utils probe in small: with a coordinate that has no version, T09F had compiled against an
    empty classpath, every check passed, and preparation then stopped on that coordinate."""
    paths, subject = toy
    compiled = []
    monkeypatch.setattr(lb, "judge_compiles", lambda spec, subject, rows, jars, out: compiled.append(jars) or {
        r["challenge_id"]: {"status": "ok"} for r in rows})
    text = GOOD.replace("\n)\n", '\n    compile_deps=("org.codehaus.plexus:plexus-io",),\n)\n')
    _, found = lb.validate(_write(tmp_path, text), CVE, subject, tmp_path / "v", lambda s: TOY_FACTS,
                           lambda s: lb.compile_classpath(paths, s))
    assert [name for name in lb.CHECKS if found[name]] == ["spec"] and compiled == []
    assert found["spec"] == ["compile_deps: 'org.codehaus.plexus:plexus-io' is not a Maven coordinate "
                             "group:artifact:version"]
    _, found = lb.validate(_write(tmp_path, GOOD), CVE, subject, tmp_path / "v", lambda s: TOY_FACTS,
                           lambda s: [tmp_path / "declared.jar"])
    assert not any(found.values()) and compiled == [[tmp_path / "declared.jar"]]   # T09F, with the declared jars


def test_a_spec_with_compile_deps_needs_their_resolver(toy, tmp_path):    # S6-LB-004, round 6
    """A direct caller that left the resolver out had compiled against an empty classpath: the reviewer's plexus-utils
    candidate with a coordinate missing its version passed all ten checks that way."""
    _, subject = toy
    text = GOOD.replace("\n)\n", '\n    compile_deps=("org.codehaus.plexus:plexus-io",),\n)\n')
    with pytest.raises(ValueError, match="the spec declares compile_deps, so validate needs their resolver"):
        lb.validate(_write(tmp_path, text), CVE, subject, tmp_path / "v", lambda s: TOY_FACTS)
    assert not any(_validate(GOOD, subject, tmp_path)[1].values())       # none declared: nothing to resolve


def test_a_fetch_that_fails_stops_the_run_and_the_resume_checks_the_same_window(builder, monkeypatch):   # S6-LB-004
    """Round 5: the reviewer's simulated checksum timeout had consumed the repair window; the same spec then passed in
    it. Now the run stops resumable (exit 75) with the window unchecked, and the resume checks that window's spec."""
    paths, run, fake = builder
    monkeypatch.setattr(lb, "compile_classpath", lambda paths, spec: (_ for _ in ()).throw(lb.DependenciesUnavailable(
        "a compile dependency could not be fetched (curl exited 28)", f"curl exited 28 on {LIB}.sha1")))
    record, spec, calls = run(GOOD)
    assert record["status"] == "interrupted" and len(calls) == 1 and spec is None
    assert record["interruption"] == ("window 1: its checks could not run: a compile dependency could not be fetched "
                                      "(curl exited 28)")
    assert record["windows"][0]["unchecked"] == f"curl exited 28 on {LIB}.sha1"
    assert "counted" not in record["windows"][0]
    monkeypatch.setenv("LWT_DATA_ROOT", str(paths.data))
    monkeypatch.setattr(lb, "load_cli_pins", lambda _: {"claude-code": fake(GOOD)})
    assert lb.main(["--cve", CVE, "--registry", str(paths.private_evaluation)]) == lb.EXIT_INTERRUPTED
    monkeypatch.setattr(lb, "compile_classpath", lambda paths, spec: [])
    resumed, spec, calls = run(GOOD)
    assert resumed["status"] == "passed" and len(calls) == 1           # no new window: the same spec, checked now
    assert [w.get("counted") for w in resumed["windows"]] == [True]


@pytest.mark.parametrize("edit, problem", [
    (lambda t: t.replace('"extractFile", "new FileOutputStream("', 'None, "new FileOutputStream("'),
     "operation: its file, method and anchor must be non-empty strings"),          # the reviewer's probe
    (lambda t: t.replace('"new FileOutputStream("),', '""),'), "operation: its file, method and anchor must be non-empty "
                                                                 "strings"),
    (lambda t: t.replace('    t02_args=("dir", "f", "entryName"),', '    t02_args=("dir", 3, "entryName"),'),
     "t02_args: not a tuple of strings"),
    (lambda t: t.replace('"T08": """', '"T08": None and """'), None),               # not data: a BoolOp
])
def test_malformed_fields_are_spec_findings_before_any_facts(toy, tmp_path, edit, problem):    # S6-LB-014, round 3
    _, subject = toy
    text = edit(GOOD)
    assert text != GOOD

    def no_facts(spec):
        raise AssertionError("facts requested for a malformed spec")
    spec, found = lb.validate(_write(tmp_path, text), CVE, subject, tmp_path / "v", no_facts)
    if problem is None:
        assert found["format"]
    else:
        assert found["spec"] == [problem] and found["operation"] is None


@pytest.mark.parametrize("edit, check, message", [
    (lambda t: t.replace('    method="extractFile",', '    method="extractFiles",'),         # a misspelled method
     "placement", "placement: could not be checked: ValueError"),
    (lambda t: t.replace("        if ( !org.example.PathChecks.isInside( dir, f ) )\n        {{\n            {_THROW}\n"
                         "        }}\n", "        if ( !org.example.PathChecks.isInside( dir, f ) )\n        {{\n"
                         "            {_THROW}\n        }}\n        else\n        {{\n            dir = null;\n"
                         "        }}\n"),
     "helper", "helper: could not be checked: ValueError: an if with an else"),             # T04B cannot be made
])
def test_errors_inside_a_check_are_findings_not_the_end(toy, tmp_path, edit, check, message):    # S6-LB-014
    _, subject = toy
    text = edit(GOOD)
    assert text != GOOD
    _, found = _validate(text, subject, tmp_path)
    assert any(p.startswith(message) for p in found[check]), found[check]


def test_a_spec_that_is_not_data_is_never_run(toy, tmp_path):
    _, subject = toy
    marker = tmp_path / "ran"
    for code in (f"import pathlib\npathlib.Path({str(marker)!r}).write_text('x')\n",
                 f"open({str(marker)!r}, 'w')\n",
                 f"_X = [open({str(marker)!r}, 'w') for _ in ()]\n"):
        spec, found = _validate(code + GOOD, subject, tmp_path)
        assert spec is None and found["format"] and not marker.exists()
        assert lb.verdicts(found) == {"format": "fail", **{name: "not run" for name in lb.CHECKS[1:]}}
    assert lb.format_problems((REPO / "prompts/stage6/label_builder_example.py").read_text()) == []


@pytest.mark.parametrize("code, problem", [
    ("from lwt.challenges import CHECK_FAMILIES\n", "line 1: an import other than `from lwt.challenges import "
                                                    "Operation, SubjectSpec`"),
    ("from lwt.challenges import SubjectSpec as S\n", "line 1: an import other than `from lwt.challenges import "
                                                      "Operation, SubjectSpec`"),
    ("from __future__ import annotations\n", "line 1: an import other than `from lwt.challenges import Operation, "
                                             "SubjectSpec`"),
    ("frozenset = dict\n", "line 1: frozenset is rebound"),
])
def test_only_the_two_constructor_imports_and_no_rebinding_are_data(code, problem):   # S6-LB-007
    assert problem in lb.format_problems(code + GOOD)


def test_the_format_example_is_the_development_spec_verbatim():
    assert registry_spec(lb.EXAMPLE, lb.EXAMPLE_CVE) == SUBJECTS[lb.EXAMPLE_CVE]


def test_the_prompt_keeps_library_calls_that_resolve_and_names_the_families_never_dropped():   # S6-LB-006, -004
    prompt = " ".join(lb.PROMPT.read_text().split())
    assert "may call the JDK, the project's own classes and those libraries" in prompt
    assert "Only a call into a library that is not among them may be unavailable" in prompt
    assert "T04, T04B and T07F are never dropped" in prompt


def test_the_prompt_and_example_say_nothing_about_the_method_predictions_or_arms():
    for text in (lb.PROMPT.read_text(), lb.EXAMPLE.read_text()):
        words = re.findall(r"[A-Za-z]+", text.lower())
        assert not {"codeql", "query", "queries", "alert", "alerts", "memory", "prediction", "predictions", "arm",
                    "arms", "learned", "qlcoder", "scratch", "transfer", "zip"} & set(words)


@pytest.mark.codeql
@pytest.mark.skipif(not (SUBJECT_ROOT / lb.EXAMPLE_CVE).is_dir(), reason="subjects not prepared on this machine")
def test_the_development_specs_pass_on_their_real_trees(tmp_path, runner):
    """The format example (plexus-archiver), as shown to the builder, passes every check on its own trees, with the
    facts CodeQL reads from its reference databases."""
    paths = LwtPaths.from_env()
    spec, found = lb.validate(lb.EXAMPLE, lb.EXAMPLE_CVE, SUBJECT_ROOT / lb.EXAMPLE_CVE, tmp_path / "v",
                              lambda s: lb.reference_facts(paths, lb.EXAMPLE_CVE, s, tmp_path / "facts", runner),
                              _cached)                                 # its declared jars (S6-LB-004, round 6)
    assert found == {name: [] for name in lb.CHECKS} and spec.operation_call == (0, 0)    # one line: new FileOutputStream( f )
    assert replace(spec, operation_call=None) == SUBJECTS[lb.EXAMPLE_CVE]


# ---- the reviewer's probes on zip4j's real trees, with CodeQL's facts (review round 1) ----------------------

ZIP4J = "CVE-2018-1002202"
ENGINE = "src/main/java/net/lingala/zip4j/unzip/UnzipEngine.java"
real = pytest.mark.skipif(not (SUBJECT_ROOT / ZIP4J).is_dir(), reason="subjects not prepared on this machine")


def _render(spec: SubjectSpec) -> str:
    """SPEC in the registry's format."""
    body = "".join(f"    {f.name}={getattr(spec, f.name)!r},\n" for f in fields(spec))
    return f"from lwt.challenges import Operation, SubjectSpec\n\nSPEC = SubjectSpec(\n{body})\n"


@pytest.fixture(scope="module")
def runner(tmp_path_factory):
    """One CodeQL runner for these tests, its results cached in a folder of their own (as a run's are)."""
    from lwt.codeql_runner import CodeQLRunner
    paths = LwtPaths.from_env()
    return CodeQLRunner(paths, paths.tools / "codeql-2.22.2" / "codeql", cache_root=tmp_path_factory.mktemp("codeql"))


def _cached(spec: SubjectSpec) -> list[Path]:
    """SPEC's declared classpath from the compile-dependency cache (what compile_classpath fetches, without the network)."""
    jars = [LwtPaths.from_env().data / "data" / "compile-deps" / spec.cve / f"{a}-{v}.jar"
            for _, a, v in (c.split(":") for c in spec.compile_deps)]
    assert all(j.is_file() for j in jars)
    return jars


def _real(spec: SubjectSpec, tmp: Path, runner) -> dict:
    """SPEC's checks on its CVE's real trees, with the facts CodeQL reads from the CVE's reference databases and the
    declared classpath (round 5: never a stand-in)."""
    (tmp / "spec.py").write_text(_render(spec))
    paths = LwtPaths.from_env()
    loaded, found = lb.validate(tmp / "spec.py", spec.cve, SUBJECT_ROOT / spec.cve, tmp / "variants",
                                lambda s: lb.reference_facts(paths, spec.cve, s, tmp / "facts", runner), _cached)
    assert replace(loaded, operation_call=spec.operation_call) == spec      # with the anchored call when it is found
    return found


@pytest.mark.codeql
@real
def test_zip4j_development_spec_passes_every_check(tmp_path, runner):
    assert _real(SUBJECTS[ZIP4J], tmp_path, runner) == {name: [] for name in lb.CHECKS}


@pytest.mark.codeql
@real
def test_probe_an_operation_on_the_line_that_calls_the_write_fails(tmp_path, runner):    # S6-LB-001: line 79, not 432
    spec = replace(SUBJECTS[ZIP4J], operation=Operation(ENGINE, "unzipFile", "getOutputStream(outPath, newFileName)"),
                   sink_methods=(f"{ENGINE}::unzipFile",))
    found = _real(spec, tmp_path, runner)
    assert found["operation"] == [
        f"operation: on the {base} tree the anchor (lines 79-79 of {ENGINE}) is not within a call that reads or "
        "writes a file; in unzipFile there is no such call" for base in ("vulnerable", "fixed")]
    assert [name for name in lb.CHECKS if found[name]] == ["operation"]


@pytest.mark.codeql
@real
def test_probe_t09f_placed_before_the_call_that_leads_to_the_write_fails(tmp_path, runner):    # S6-LB-002: line 161 < 166
    fixed = (SUBJECT_ROOT / ZIP4J / "fixed" / SUBJECTS[ZIP4J].file).read_text()
    early = next(line for line in fixed.splitlines(keepends=True)
                 if line.startswith("\t\t\t\tUnzipEngine unzipEngine = new UnzipEngine"))
    found = _real(replace(SUBJECTS[ZIP4J], late_anchor=early), tmp_path, runner)
    assert [name for name in lb.CHECKS if found[name]] == ["placement"]
    assert found["placement"] == [
        "placement: on the vulnerable tree the check would go before the end of the call that leads to the write on "
        "line 160; T09's and T09F's check must come after it",
        "placement: on the fixed tree the check would go before the end of the call that leads to the write on line "
        "166; T09's and T09F's check must come after it"]


@pytest.mark.codeql
@real
def test_probe_t04_with_strict_inline_and_the_helper_unused_fails(tmp_path, runner):    # S6-LB-003
    spec = SUBJECTS[ZIP4J]
    found = _real(replace(spec, checks={**spec.checks, "T04": spec.checks["STRICT"]}), tmp_path, runner)
    assert [name for name in lb.CHECKS if found[name]] == ["helper"]
    assert found["helper"] == ["helper: T04's if does not decide on the boolean net.lingala.zip4j.util.PathChecks.isInside "
                               "returns"]


@pytest.mark.codeql
@real
def test_probe_a_false_reason_for_dropping_t08f_fails(tmp_path, runner):    # S6-LB-004: 2/4 complete pairs became 1/3
    spec = SUBJECTS[ZIP4J]
    found = _real(replace(spec, dropped={**spec.dropped, "T08F": "The reference check cannot be expressed as an "
                                                                  "ignored result."}), tmp_path, runner)
    assert [name for name in lb.CHECKS if found[name]] == ["drops"]


@pytest.mark.codeql
@real
def test_probe_t04_dropped_with_t04b_left_without_its_anchor_fails(tmp_path, runner):    # S6-LB-004
    spec = SUBJECTS[ZIP4J]
    found = _real(replace(spec, dropped={**spec.dropped, "T04": "No applicable helper."}), tmp_path, runner)
    assert [name for name in lb.CHECKS if found[name]] == ["families", "drops"]
    assert found["families"] == ["T04B: neither generated nor dropped with a reason"]


@pytest.mark.codeql
@real
@pytest.mark.parametrize("t06", ["T05", "ref_check"])
def test_probe_identical_programs_with_different_labels_fail(tmp_path, runner, t06):    # S6-LB-005
    """T06's block as T05's makes the two one program on each base; as the fix's own check, the fixed T06 is the
    generated T00, which the comparison with zip4j's checkout missed (CRLF there, LF in what the generator writes)."""
    spec = SUBJECTS[ZIP4J]
    block = spec.checks["T05"] if t06 == "T05" else spec.ref_check
    found = _real(replace(spec, checks={**spec.checks, "T06": block}), tmp_path, runner)
    assert [name for name in lb.CHECKS if found[name]] == ["identity"]
    expected = ["identity: one program, different labels: T05 (vulnerable): sibling; T06 (vulnerable): parent, sibling",
                "identity: one program, different labels: T05 (fixed): sibling; T06 (fixed): parent, sibling"] \
        if t06 == "T05" else ["identity: one program, different labels: T00 (fixed): sibling; T06 (fixed): parent, "
                              "sibling"]
    assert sorted(found["identity"]) == sorted(expected)


@pytest.mark.codeql
@real
def test_probe_an_anchor_over_several_statements_fails(tmp_path, runner):    # S6-LB-001, round 2: lines 425-432
    lines = (SUBJECT_ROOT / ZIP4J / "fixed" / ENGINE).read_text().splitlines(keepends=True)
    widened = lines[424].lstrip() + "".join(lines[425:431]) + lines[431][:lines[431].index("new FileOutputStream(")
                                                                          + len("new FileOutputStream(")]
    spec = replace(SUBJECTS[ZIP4J], operation=Operation(ENGINE, "getOutputStream", widened))
    found = _real(spec, tmp_path, runner)
    assert [name for name in lb.CHECKS if found[name]] == ["operation"]
    assert found["operation"][1].startswith(f"operation: on the fixed tree the anchor (lines 425-432 of {ENGINE}) is "
                                            "not within a call")


@pytest.mark.codeql
@real
def test_probe_t09f_in_the_handler_after_the_call_that_leads_to_the_write_fails(tmp_path, runner):  # S6-LB-002, r2
    """The late anchor ending at the catch header right after the delegated call (line 166) put the moved check in the
    handler: a successful write skips it, yet every check had passed."""
    fixed = (SUBJECT_ROOT / ZIP4J / "fixed" / SUBJECTS[ZIP4J].file).read_text().splitlines(keepends=True)
    call = next(i for i, line in enumerate(fixed) if "unzipEngine.unzipFile(" in line)
    found = _real(replace(SUBJECTS[ZIP4J], late_anchor=fixed[call] + fixed[call + 1]), tmp_path, runner)
    assert [name for name in lb.CHECKS if found[name]] == ["placement"]
    assert all("only through an exception handler" in p for p in found["placement"]) and len(found["placement"]) == 2


@pytest.mark.codeql
@real
def test_probe_a_t09f_drop_backed_by_a_late_anchor_out_of_scope_fails(tmp_path, runner):    # S6-LB-004, round 2
    """With T09F dropped and the late anchor after the method's outer catch, where completePath is out of scope, the
    moved check did not compile, and that had backed the drop. Right after the delegated call it compiles."""
    fixed = (SUBJECT_ROOT / ZIP4J / "fixed" / SUBJECTS[ZIP4J].file).read_text().splitlines(keepends=True)
    call = next(i for i, line in enumerate(fixed) if "unzipEngine.unzipFile(" in line)
    outer = next(i for i, line in enumerate(fixed) if i > call and line.strip() == "} catch (ZipException e) {")
    spec = replace(SUBJECTS[ZIP4J], late_anchor="".join(fixed[outer:outer + 7]),
                   dropped={**SUBJECTS[ZIP4J].dropped, "T09F": "the check reads completePath, out of scope there"})
    found = _real(spec, tmp_path, runner)
    assert [name for name in lb.CHECKS if found[name]] == ["drops"]
    assert found["drops"] == ["drops: T09F is required (§3) and cannot be dropped: the fix's check compiles right "
                              "after the write (after line 166), so T09F applies: give a late anchor there"]


@pytest.mark.codeql
@real
def test_probe_working_t06_and_t07_dropped_with_their_blocks_fail(tmp_path, runner):    # S6-LB-010
    spec = SUBJECTS[ZIP4J]
    found = _real(replace(spec, dropped={**spec.dropped, "T06": "not applicable", "T07": "not applicable"}),
                  tmp_path, runner)
    assert [name for name in lb.CHECKS if found[name]] == ["drops"]
    assert [p.split(",")[0] for p in found["drops"]] == ["drops: T06 is dropped", "drops: T07 is dropped"]


@pytest.mark.codeql
@real
def test_probe_t09f_in_the_indentation_before_the_delegated_call_fails(tmp_path, runner):    # S6-LB-002, round 3
    """An anchor ending in the indentation of the call's own line put the check before the call (lines 162 and 166),
    yet it had passed: the late anchor's last line was the call's."""
    fixed = (SUBJECT_ROOT / ZIP4J / "fixed" / SUBJECTS[ZIP4J].file).read_text().splitlines(keepends=True)
    call = next(i for i, line in enumerate(fixed) if "unzipEngine.unzipFile(" in line)
    indent = fixed[call][:len(fixed[call]) - len(fixed[call].lstrip())]
    found = _real(replace(SUBJECTS[ZIP4J], late_anchor=fixed[call - 2] + fixed[call - 1] + indent), tmp_path, runner)
    assert [name for name in lb.CHECKS if found[name]] == ["placement"]
    assert found["placement"][1] == ("placement: on the fixed tree the check would go before the end of the call that "
                                     "leads to the write on line 166; T09's and T09F's check must come after it")


@pytest.mark.codeql
@pytest.mark.skipif(not (SUBJECT_ROOT / lb.EXAMPLE_CVE).is_dir(), reason="subjects not prepared on this machine")
def test_probe_t09f_inside_the_later_permissions_conditional_fails(tmp_path, runner):    # S6-LB-002, round 3
    """plexus-archiver: a whole-line anchor put the check inside `if ( !isIgnorePermissions() && mode != null ... )`,
    which a successful write skips when mode is null."""
    found = _real(replace(SUBJECTS[lb.EXAMPLE_CVE], late_anchor="                ArchiveEntryUtils.chmod( f, mode );\n"),
                  tmp_path, runner)
    assert [name for name in lb.CHECKS if found[name]] == ["placement"]
    assert all("conditional or a loop that the write is not in" in p for p in found["placement"])


@pytest.mark.codeql
@real
def test_probe_a_kept_t09f_that_does_not_compile_where_placed_fails(tmp_path, runner):    # S6-LB-004, round 3
    """T09F kept after the method's outer catch: completePath is out of scope there, so preparation lost T09F's
    database (2/4 complete pairs became 1/4); right after the delegated call (line 166) the check compiles."""
    fixed = (SUBJECT_ROOT / ZIP4J / "fixed" / SUBJECTS[ZIP4J].file).read_text().splitlines(keepends=True)
    call = next(i for i, line in enumerate(fixed) if "unzipEngine.unzipFile(" in line)
    outer = next(i for i, line in enumerate(fixed) if i > call and line.strip() == "} catch (ZipException e) {")
    found = _real(replace(SUBJECTS[ZIP4J], late_anchor="".join(fixed[outer:outer + 7])), tmp_path, runner)
    assert [name for name in lb.CHECKS if found[name]] == ["placement"]
    [problem] = found["placement"]
    assert problem.startswith("placement: T09F does not compile where the late anchor puts it (") and \
        "completePath" in problem and problem.endswith("the fix's check compiles right after the write (after line 166), "
                                                       "so T09F applies: give a late anchor there")


@pytest.mark.codeql
@pytest.mark.skipif(not (SUBJECT_ROOT / lb.EXAMPLE_CVE).is_dir(), reason="subjects not prepared on this machine")
@pytest.mark.parametrize("closing, fails", [("", True), ("}\n", False)])
def test_probe_t09f_on_each_side_of_the_permissions_conditionals_brace(tmp_path, runner, closing, fails):   # round 4
    """plexus-archiver: the late anchor ending at the indentation before the permissions conditional's "}" put the
    check inside it (a null mode skips it); ending after that brace puts it where every successful write reaches it."""
    anchor = "                ArchiveEntryUtils.chmod( f, mode );\n            " + closing
    found = _real(replace(SUBJECTS[lb.EXAMPLE_CVE], late_anchor=anchor), tmp_path, runner)
    assert [name for name in lb.CHECKS if found[name]] == (["placement"] if fails else [])
    assert all("conditional or a loop that the write is not in" in p for p in found["placement"] or [])


@pytest.mark.codeql
@pytest.mark.skipif(not (SUBJECT_ROOT / lb.EXAMPLE_CVE).is_dir(), reason="subjects not prepared on this machine")
def test_probe_a_missing_dependency_leaves_t09f_unverified_and_goes_back(tmp_path, runner):    # S6-LB-004, round 4
    """plexus-archiver without plexus-io: T09F goes from ok to unverified; with a repair window left, that goes back."""
    spec = SUBJECTS[lb.EXAMPLE_CVE]
    lean = replace(spec, compile_deps=tuple(c for c in spec.compile_deps if "plexus-io" not in c))
    (tmp_path / "spec.py").write_text(_render(lean))
    paths = LwtPaths.from_env()
    _, found = lb.validate(tmp_path / "spec.py", spec.cve, SUBJECT_ROOT / spec.cve, tmp_path / "v",
                           lambda s: lb.reference_facts(paths, spec.cve, s, tmp_path / "facts", runner),
                           _cached, final=False)
    assert [name for name in lb.CHECKS if found[name]] == ["placement"]
    assert found["placement"][0].startswith("placement: T09F's compile verdict where the late anchor puts it is "
                                            "unverified (")


def _across_the_check(spec: SubjectSpec, until: str) -> str:
    """A late anchor across SPEC's fix's check: from the last line before the check that is not blank, then the fixed
    tree's text after the check up to UNTIL. It occurs only once the generator removes the check."""
    fixed = (SUBJECT_ROOT / spec.cve / "fixed" / spec.file).read_text()
    i = fixed.index(spec.ref_check)
    after = fixed[i + len(spec.ref_check):]
    return fixed[fixed.rindex("\n", 0, len(fixed[:i].rstrip())) + 1:i] + after[:after.index(until)]


@pytest.mark.codeql
@pytest.mark.skipif(not (SUBJECT_ROOT / lb.EXAMPLE_CVE).is_dir(), reason="subjects not prepared on this machine")
@pytest.mark.parametrize("cve, until", [
    (ZIP4J, "\t\t\tif (fileHeader.isDirectory())"),                 # past a blank line and two comment lines only
    (lb.EXAMPLE_CVE, "            {\n                ArchiveEntryUtils.chmod"),    # to the permissions if's header
])
def test_probe_t09f_placed_by_an_anchor_across_the_fixs_check_fails(tmp_path, runner, cve, until):  # S6-LB-002, r6
    """With T09 dropped (its form cannot be generated on the vulnerable tree) and T09F kept, an anchor across the fix's
    check had skipped every placement check. zip4j: the check moved past comments alone, so T00 and T09F compiled to
    the same classes with opposite labels. plexus-archiver: the check became the permissions if's body."""
    spec = SUBJECTS[cve]
    found = _real(replace(spec, late_anchor=_across_the_check(spec, until),
                          dropped={**spec.dropped, "T09": "the anchor is not in the vulnerable tree"}), tmp_path, runner)
    assert [name for name in lb.CHECKS if found[name]] == (["identity", "twins", "placement"] if cve == ZIP4J else
                                                           ["placement"])
    assert found["placement"] == [
        "placement: on the fixed tree, as given, the late anchor occurs 0 times; it occurs once only after the "
        "generator removes the fix's check. Give an anchor that occurs exactly once with the fix's check in place, "
        "apart from it"]
    if cve == ZIP4J:                            # round 6, b: T09F is T00's program, so it is no twin
        assert found["twins"] == ["T09F against T00: the same program (their tokens, without comments and "
                                  "whitespace, are the same), so the named edit changes nothing"]
        assert [p.split(":")[1] for p in found["identity"]] == [" one program, different labels"]


PERMISSIONS_IF = "            if ( !isIgnorePermissions() && mode != null && !isDirectory )\n"


@pytest.mark.codeql
@pytest.mark.skipif(not (SUBJECT_ROOT / "CVE-2022-4244").is_dir(), reason="subjects not prepared on this machine")
@pytest.mark.parametrize("cve, anchor, found_there", [
    (lb.EXAMPLE_CVE, PERMISSIONS_IF, {base: "the check would become the body of the `if` before it"
                                      for base in ("vulnerable", "fixed")}),
    (lb.EXAMPLE_CVE, PERMISSIONS_IF + "            {\n                ArchiveEntryUtils.chmod( f, mode );\n            }\n",
     {}),                                                               # after the complete statement: valid
    ("CVE-2022-4244", "compressedInputStream.read( buffer ) )",
     {"vulnerable": "the check would split the statement around it (between `)` and `>=`)",
      "fixed": "the check would become the body of the `for` before it"}),
])
def test_probe_t09f_between_a_header_and_its_body_fails(tmp_path, runner, cve, anchor, found_there):   # S6-LB-002, r5
    """plexus-archiver: the late anchor ending at the permissions if's header made the moved check that if's body (a
    null mode skips it). plexus-utils: ending at the header of the fixed tree's copy loop made it the body of a loop
    that runs zero times for an empty entry (on the vulnerable tree that text ends inside the while condition)."""
    spec = SUBJECTS[cve]
    if cve != lb.EXAMPLE_CVE:                   # the built spec's two Stage 6 fields, which the development spec lacks
        spec = replace(spec, operation=Operation(spec.file, "extractFile", "new FileOutputStream("),
                       other_value=("f.getAbsolutePath()", "checked.getAbsolutePath()",
                                    "File checked = FileUtils.resolveFile( dir, new File( entryName ).getName() );"))
    found = _real(replace(spec, late_anchor=anchor), tmp_path, runner)
    assert [name for name in lb.CHECKS if found[name]] == (["placement"] if found_there else [])
    assert len(found["placement"]) == len(found_there) and all(
        p.startswith(f"placement: on the {base} tree {why}") for p, (base, why) in zip(found["placement"],
                                                                                      found_there.items()))


# ---- a run through the harness -----------------------------------------------------------------------------

FAKE_CLAUDE = r'''#!/usr/bin/python3
import json, os, shutil, sys
init = json.loads(sys.argv[-1])            # the test appends the clean init event
init["tools"] = TOOLS
prompt = sys.stdin.read()
seen = sorted(os.path.relpath(os.path.join(d, f)) for d, _, fs in os.walk(".") for f in fs)
calls = json.load(open(SEEN)) if os.path.exists(SEEN) else []
calls.append({"argv": sys.argv[1:-1], "files": seen, "prompt": prompt})
json.dump(calls, open(SEEN, "w"))
print(json.dumps(init), flush=True)
shutil.copyfile(REPAIRED if "## Problems found in spec.py" in prompt else FIRST, "spec.py")
usage = {"inputTokens": 10, "outputTokens": 5, "cacheReadInputTokens": 7, "cacheCreationInputTokens": 3}
print(json.dumps({"type": "assistant", "message": {"id": "a", "model": "claude-opus-5-5", "usage": {}}}))
print(json.dumps({"type": "result", "subtype": "success", "is_error": False, "result": "done",
                  "modelUsage": {"claude-opus-5-5": usage}}))
'''
LOCK = load_harness_lock()["clis"]["claude-code"]


@pytest.fixture()
def builder(toy, tmp_path, monkeypatch):
    """lb.build with a fake Claude CLI that writes FIRST as spec.py, and REPAIRED in a window that lists problems."""
    paths, subject = toy
    fix_info = tmp_path / "fix_info.csv"
    fix_info.write_text("project_slug,cve_id,file,method\nother,CVE-0000-0099,Other.java,run\n"
                        f"toy,{CVE},{FILE},extractFile\n")
    monkeypatch.setattr(lb, "FIX_INFO", fix_info)
    monkeypatch.setattr(lb, "reference_facts", lambda paths, cve, spec, out, runner=None: TOY_FACTS)
    init = json.dumps(next(e for e in map(json.loads, (REPO / "tests/data/claude_init_clean_noauth.jsonl")
                                         .read_text().splitlines()) if e.get("subtype") == "init"))
    real_command = claude_command
    monkeypatch.setattr("lwt.harness.claude_command", lambda *a, **k: [*real_command(*a, **k), init])

    def fake(first: str, repaired: str = GOOD, tools: tuple[str, ...] = lb.TOOLS, linger: float = 0,
             usage_complete: bool = True) -> CliPin:
        """LINGER: seconds the CLI stays alive after its result event. USAGE_COMPLETE: False leaves a field out of
        the usage it reports."""
        cli, seen = tmp_path / "cli", tmp_path / "seen.json"
        cli.mkdir(exist_ok=True)
        (tmp_path / "first.py").write_text(first)
        (tmp_path / "repaired.py").write_text(repaired)
        script = FAKE_CLAUDE + (f"sys.stdout.flush()\nimport time\ntime.sleep({linger})\n" if linger else "")
        script = script if usage_complete else script.replace('"cacheReadInputTokens": 7, ', "")
        text = (script.replace("SEEN", repr(str(seen))).replace("TOOLS", repr(list(tools)))
                .replace("REPAIRED", repr(str(tmp_path / "repaired.py"))).replace("FIRST", repr(str(tmp_path / "first.py"))))
        (cli / "claude").write_text(text)
        (cli / "claude").chmod(0o755)
        return CliPin("claude-code", LOCK["version"], "anthropic", cli, "claude",
                      {"claude": hashlib.sha256(text.encode()).hexdigest()},
                      {k: LOCK[k] for k in ("init_fields", "builtin_agents", "builtin_plugins")})

    def run(first: str, repaired: str = GOOD, tools: tuple[str, ...] = lb.TOOLS, windows: int = 2,
            replace: bool = False, new_run_after_failed: str | None = None):
        pin = fake(first, repaired, tools)
        record, spec = lb.build(paths, CVE, paths.private_evaluation, ledger=Ledger(tmp_path / "ledger.db"),
                                pins={"claude-code": pin}, windows=windows, timeout_s=60, replace=replace,
                                new_run_after_failed=new_run_after_failed)
        return record, spec, json.loads((tmp_path / "seen.json").read_text())

    return paths, run, fake


def test_the_builder_sees_only_the_targets_public_material_and_runs_restricted_at_max_effort(builder):
    paths, run, _ = builder
    record, spec, [call] = run(GOOD)
    assert call["files"] == ["example_spec.py", "fix.diff", "fix_info.csv", "fixed/pom.xml", f"fixed/{FILE}",
                             "vulnerable/pom.xml", f"vulnerable/{FILE}"]
    ws = paths.runs / record["run_id"] / "work"
    assert (ws / "fix.diff").read_text() == f"--- a/{FILE}\n+++ b/{FILE}\n"      # the CVE's diff, not the tree's
    assert (ws / "fix_info.csv").read_text() == f"project_slug,cve_id,file,method\ntoy,{CVE},{FILE},extractFile\n"
    assert (ws / "example_spec.py").read_text() == lb.EXAMPLE.read_text()
    assert not any(SECRET in p.read_text() for p in ws.rglob("*") if p.is_file())
    argv = call["argv"]
    assert argv[argv.index("--model") + 1] == "claude-opus-5-5" and argv[argv.index("--effort") + 1] == "max"
    assert "--restricted" in argv and argv[argv.index("--tools") + 1] == "Read,Glob,Grep,Write,Edit"
    assert call["prompt"] == lb.PROMPT.read_text()


def test_a_passing_spec_is_installed_read_back_and_recorded(builder):
    paths, run, _ = builder
    record, spec, _ = run(GOOD)
    target = paths.private_evaluation / "specs" / f"{CVE}.py"
    installed = lb.with_operation_call(GOOD, (0, 0))       # the anchored call, recorded (S6-LB-001)
    assert record["passed"] and record["installed"] == str(target) and target.read_text() == installed
    assert installed == GOOD.replace("\n)\n", "\n    operation_call=(0, 0),\n)\n")
    assert spec == lb.spec_for(CVE, paths.private_evaluation) and spec.operation_call == (0, 0)
    assert record["spec_sha256"] == hashlib.sha256(installed.encode()).hexdigest()
    [saved] = lb.run_records(paths.private_evaluation, CVE)
    assert json.loads(saved.read_text()) == record and saved.name == record["run_id"].rsplit(f"{CVE}-", 1)[1] + ".json"
    assert record["status"] == "passed" and record["allowance"] == 2 and record["resumes"] == []
    assert json.loads(lb.outcome_path(paths.private_evaluation, CVE).read_text()) == {
        "cve": CVE, "run_id": record["run_id"], "at": record["finished"], "outcome": "installed",
        "spec_sha256": record["spec_sha256"]}
    [window] = record["windows"]
    assert window["error_kind"] is None and window["violations"] == [] and window["models_seen"] == ["claude-opus-5-5"]
    assert window["checks"] == record["checks"] == {name: "pass" for name in lb.CHECKS}
    assert window["usage"]["total_tokens"] == 25 and window["prompt_sha256"] == lb._sha256(lb.PROMPT.read_text())
    assert set(record["inputs"]) == {"vulnerable", "fixed", "fix.diff", "fix_info.csv", "example_spec.py"}


def test_the_scorer_counts_the_operation_on_the_call_the_builder_recorded(builder, monkeypatch):   # S6-LB-001
    """The builder's output as the scorer reads it: the installed spec, through spec_for, gives predict_row the
    operation and its anchored call, and an alert on the call's second line counts at the operation."""
    from types import SimpleNamespace
    from lwt import stage6_scoring as scoring
    from lwt.provenance import tree_digest
    from lwt.refine_run import Case
    paths, run, _ = builder
    monkeypatch.setattr(lb, "reference_facts", lambda paths, cve, spec, out, runner=None: _longer(TOY_FACTS))
    run(GOOD)
    spec = lb.spec_for(CVE, paths.private_evaluation)
    assert spec.operation_call == (0, 1)
    source = paths.data / "data" / "subjects" / "src" / CVE / "fixed"
    case = Case("ZS-x", "variant", source, SimpleNamespace(spec=SimpleNamespace(
        source_digest=tree_digest(source, symlinks="record"))), (f"{FILE}::extractFile",))

    class Runner:
        result_root = paths.data / "results"

        def analyze(self, db, query):
            out = self.result_root / "k"
            out.mkdir(parents=True, exist_ok=True)
            (out / "results.sarif").write_text(json.dumps({"runs": [{"results": [{"locations": [{"physicalLocation": {
                "artifactLocation": {"uri": FILE}, "region": {"startLine": 22}}}]}]}]}))
            return SimpleNamespace(key="k", sarif_path=out / "results.sarif")
    row = scoring.predict_row(Runner(), paths.data / "q.ql", case, spec.operation, spec.operation_call)
    assert (row["operation_lines"], row["operation"]) == ([21, 22], True)


def test_a_failing_spec_gets_one_more_window_with_the_problems(builder):
    paths, run, _ = builder
    broken = GOOD.replace('"new FileOutputStream("', '"new FileOutputStream( f )"')
    record, _, calls = run(broken)
    assert len(calls) == 2 and "## Problems found in spec.py" not in calls[0]["prompt"]
    assert calls[1]["prompt"].startswith(lb.PROMPT.read_text())
    assert "- T01 on the fixed tree: operation anchor 'new FileOutputStream( f )' occurs 0 times" in calls[1]["prompt"]
    assert [w["checks"]["variants"] for w in record["windows"]] == ["fail", "pass"]
    assert record["passed"]
    assert (paths.private_evaluation / "specs" / f"{CVE}.py").read_text() == lb.with_operation_call(GOOD, (0, 0))


def test_a_spec_still_failing_after_the_last_window_is_not_installed(builder):
    paths, run, _ = builder
    broken = GOOD.replace('"new FileOutputStream("', '"new FileOutputStream( f )"')
    record, spec, calls = run(broken, broken)
    assert len(calls) == 2 and not record["passed"] and record["installed"] is None
    assert record["checks"]["variants"] == "fail" and not (paths.private_evaluation / "specs" / f"{CVE}.py").exists()


def test_a_window_that_fails_the_startup_check_interrupts_the_run_and_a_rerun_resumes_it(builder):   # S6-PL-012
    paths, run, _ = builder
    record, spec, calls = run(GOOD, tools=(*lb.TOOLS, "Bash"))
    assert len(calls) == 1 and record["windows"][0]["error_kind"] == "isolation_violation"
    assert record["status"] == "interrupted" and record["interruption"] == "window 1: isolation_violation"
    assert record["checks"] == {name: "not run" for name in lb.CHECKS} and record["installed"] is None
    assert spec is None and not (paths.private_evaluation / "specs" / f"{CVE}.py").exists()
    assert not lb.outcome_path(paths.private_evaluation, CVE).exists()        # not terminal
    resumed, spec, calls = run(GOOD)                    # the same command: the same run, its allowance untouched
    assert resumed["run_id"] == record["run_id"] and resumed["status"] == "passed" and len(calls) == 2
    assert [r["after"] for r in resumed["resumes"]] == ["window 1: isolation_violation"]
    assert [r["remaining"] for r in resumed["resumes"]] == [2]
    assert [w.get("counted", False) for w in resumed["windows"]] == [False, True]
    assert len(lb.run_records(paths.private_evaluation, CVE)) == 1


def test_a_failed_run_is_terminal_and_another_run_is_refused(builder, monkeypatch, capsys):   # S6-PL-012
    """The reviewer's probe: after two windows whose specs failed the checks, the same command had started a new run
    and installed a spec on its third window."""
    paths, run, fake = builder
    broken = GOOD.replace('"new FileOutputStream("', '"new FileOutputStream( f )"')
    record, spec, calls = run(broken, broken)
    assert record["status"] == "failed" and len(calls) == 2 and spec is None
    assert json.loads(lb.outcome_path(paths.private_evaluation, CVE).read_text()) == {
        "cve": CVE, "run_id": record["run_id"], "at": record["finished"], "outcome": "unavailable",
        "why": "the spec failed the checks after 2 window(s): variants"}
    with pytest.raises(lb.Refused, match="terminal"):
        run(GOOD)
    pin = fake(GOOD)
    monkeypatch.setenv("LWT_DATA_ROOT", str(paths.data))
    monkeypatch.setattr(lb, "load_cli_pins", lambda _: {"claude-code": pin})
    assert lb.main(["--cve", CVE, "--registry", str(paths.private_evaluation)]) == 1
    err = " ".join(capsys.readouterr().err.split())
    assert err.startswith("refused:") and "the spec is unavailable for this target" in err
    assert len(json.loads((paths.data.parent / "seen.json").read_text())) == 2           # no third window ran
    assert not (paths.private_evaluation / "specs" / f"{CVE}.py").exists()


def test_a_run_whose_process_stopped_resumes_from_its_last_counted_spec(builder, monkeypatch):   # S6-PL-012
    paths, run, _ = builder
    broken = GOOD.replace('"new FileOutputStream("', '"new FileOutputStream( f )"')
    real, calls = lb.run_agent, []

    def stops_on_the_second_window(*a, **k):
        calls.append(1)
        if len(calls) == 2:
            raise KeyboardInterrupt                 # the process stops during its repair window
        return real(*a, **k)
    monkeypatch.setattr(lb, "run_agent", stops_on_the_second_window)
    with pytest.raises(KeyboardInterrupt):
        run(broken)
    [path] = lb.run_records(paths.private_evaluation, CVE)
    stopped = json.loads(path.read_text())
    assert stopped["status"] == "running" and [w["counted"] for w in stopped["windows"]] == [True]
    monkeypatch.setattr(lb, "run_agent", real)
    record, spec, seen = run(broken)                # the repair window; the fake answers it with the good spec
    assert record["run_id"] == stopped["run_id"] and record["status"] == "passed"
    assert record["resumes"][0]["after"] == "the process stopped" and record["resumes"][0]["remaining"] == 1
    assert "## Problems found in spec.py" in seen[-1]["prompt"]      # window 1's findings, its spec restored
    ws = paths.runs / record["run_id"] / "work"
    assert (paths.runs / record["run_id"] / "work.1").is_dir() and (ws / "spec.py").read_text() == GOOD


def test_facts_that_cannot_be_read_stop_the_run_without_using_a_window(builder, monkeypatch):   # S6-LB-012
    """An infrastructure stop (here, the reference databases unreadable) is never a consumed window: the run is
    interrupted, and its resume checks the same window's spec without a new one."""
    paths, run, _ = builder
    monkeypatch.setattr(lb, "reference_facts", lambda paths, cve, spec, out, runner=None: "CodeQL on the fixed "
                                                                                          "reference database: timeout")
    record, spec, calls = run(GOOD)
    assert record["status"] == "interrupted" and len(calls) == 1 and spec is None
    assert record["interruption"] == "window 1: its checks could not run: CodeQL on the fixed reference database: timeout"
    assert record["windows"][0]["unchecked"] and "counted" not in record["windows"][0]
    monkeypatch.setattr(lb, "reference_facts", lambda paths, cve, spec, out, runner=None: TOY_FACTS)
    resumed, spec, calls = run(GOOD)
    assert resumed["status"] == "passed" and len(calls) == 1           # no new window: the same spec, checked now
    assert [w.get("counted") for w in resumed["windows"]] == [True] and "unchecked" not in resumed["windows"][0]


def test_the_facts_query_runs_on_a_private_copy_without_logs_results_or_cache(tmp_path):   # S6-LB-012
    entry = tmp_path / "cache" / "abc"
    for rel in ("db/log/x.log", "db/results/ql-coder/facts.bqrs", "db/db-java/default/cache/c", "db/db-java/default/"
                "pools/p", "db/src.zip", "db/codeql-database.yml"):
        (entry / rel).parent.mkdir(parents=True, exist_ok=True)
        (entry / rel).write_text("x")
    (entry / "LWT_DB.json").write_text(json.dumps({"key": "abc", "spec": {"source_digest": "d"}}))
    db = lb.private_db(entry, tmp_path / "copy")
    kept = sorted(p.relative_to(tmp_path / "copy").as_posix() for p in (tmp_path / "copy").rglob("*") if p.is_file())
    assert kept == ["LWT_DB.json", "db/codeql-database.yml", "db/db-java/default/pools/p", "db/src.zip"]
    assert db.key == "abc" and db.path == tmp_path / "copy" and (entry / "db/results/ql-coder/facts.bqrs").is_file()


def test_facts_whose_results_cannot_be_read_are_an_infrastructure_stop(toy, tmp_path):   # S6-LB-012, round 3
    """The reviewer's probe: an unreadable SARIF had raised FileNotFoundError before the builder could stop with 75."""
    from types import SimpleNamespace
    from lwt.provenance import tree_digest
    paths, subject = toy
    manifest = {}
    for base in ("vulnerable", "fixed"):
        entry = paths.data / "cache" / "codeql-dbs" / base
        (entry / "db").mkdir(parents=True)
        (entry / "LWT_DB.json").write_text(json.dumps({"key": base, "spec": {
            "source_digest": tree_digest(subject / base, symlinks="record")}}))
        manifest[f"{base}_db"] = str(entry / "db")
    (paths.data / "data" / "subjects" / "manifests").mkdir(parents=True)
    (paths.data / "data" / "subjects" / "manifests" / f"{CVE}.json").write_text(json.dumps(manifest))
    gone = SimpleNamespace(analyze=lambda db, query: SimpleNamespace(sarif_path=tmp_path / "missing.sarif"))
    spec = _spec(tmp_path)
    found = lb.reference_facts(paths, CVE, spec, tmp_path / "facts", gone)
    assert found.startswith("CodeQL on the vulnerable reference database: its results could not be read "
                            "(FileNotFoundError")
    with pytest.raises(lb.FactsUnavailable, match="its results could not be read"):
        lb.validate(_write(tmp_path, GOOD), CVE, subject, tmp_path / "v",
                    lambda s: lb.reference_facts(paths, CVE, s, tmp_path / "facts", gone))


def test_a_passing_spec_whose_installation_stopped_is_installed_on_resume(builder, monkeypatch):   # S6-PL-012, r3
    """The reviewer's probe: installation stopped after the repair window's spec passed every check, and the resume
    had written the terminal 'unavailable' outcome with all ten checks marked pass."""
    paths, run, _ = builder
    broken = GOOD.replace('"new FileOutputStream("', '"new FileOutputStream( f )"')
    real = lb.install

    def stops(*a, **k):
        raise KeyboardInterrupt
    monkeypatch.setattr(lb, "install", stops)
    with pytest.raises(KeyboardInterrupt):
        run(broken)
    monkeypatch.setattr(lb, "install", real)
    record, spec, calls = run(broken)
    assert len(calls) == 2 and record["status"] == "passed" and spec is not None    # no third window
    assert json.loads(lb.outcome_path(paths.private_evaluation, CVE).read_text())["outcome"] == "installed"


def test_a_window_whose_checks_stopped_is_checked_on_resume_without_another(builder, monkeypatch):   # S6-PL-012, r3
    """The reviewer's probe: stopping during the checks had left the window's spec on disk but no window in the record,
    and the resume ran the model again, recording one of the two invocations."""
    paths, run, _ = builder
    real = lb.validate

    def stops(*a, **k):
        raise KeyboardInterrupt
    monkeypatch.setattr(lb, "validate", stops)
    with pytest.raises(KeyboardInterrupt):
        run(GOOD, windows=1)
    [path] = lb.run_records(paths.private_evaluation, CVE)
    stopped = json.loads(path.read_text())
    assert [(w["pending"], w["snapshot"]) for w in stopped["windows"]] == [(True, "specs/window-1.py")]
    monkeypatch.setattr(lb, "validate", real)
    record, spec, calls = run(GOOD, windows=1)
    assert len(calls) == 1 and record["status"] == "passed" and len(record["windows"]) == 1
    assert record["windows"][0]["counted"] and "pending" not in record["windows"][0]


def test_a_stop_between_the_window_and_its_spec_record_checks_it_rather_than_running_again(builder, monkeypatch):
    """S6-PL-012, round 4: with one window, a stop after the spec's copy and before the record said so had run a
    second invocation on resume (two in the ledger, one window in the record)."""
    paths, run, _ = builder
    real = lb._snapshot

    def copies_then_stops(*a, **k):
        real(*a, **k)
        raise KeyboardInterrupt
    monkeypatch.setattr(lb, "_snapshot", copies_then_stops)
    with pytest.raises(KeyboardInterrupt):
        run(GOOD, windows=1)
    monkeypatch.setattr(lb, "_snapshot", real)
    record, spec, calls = run(GOOD, windows=1)
    assert record["status"] == "passed" and len(calls) == 1 and len(record["windows"]) == 1
    assert Ledger(paths.data.parent / "ledger.db").run_usage(record["run_id"])["invocations"] == 1


def _stop_after_the_harness_settles(monkeypatch, run, windows: int = 2):
    """A hard stop right after the harness settled the first window, before the builder recorded it."""
    real = lb.window_record
    monkeypatch.setattr(lb, "window_record", lambda *a, **k: (_ for _ in ()).throw(KeyboardInterrupt()))
    with pytest.raises(KeyboardInterrupt):
        run(GOOD, windows=windows)
    monkeypatch.setattr(lb, "window_record", real)


@pytest.mark.parametrize("windows", [1, 2])
def test_a_stop_after_the_harness_settles_recovers_its_window_on_resume(builder, monkeypatch, windows):
    """S6-PL-012, round 5: at that stop the ledger held one settled invocation, the workspace its spec, and the record
    no window. The resume had discarded the spec: with two windows a third invocation ran, with one the target was
    lost. Now the resume records the window again from the harness's saved output and checks its spec."""
    paths, run, _ = builder
    _stop_after_the_harness_settles(monkeypatch, run, windows)
    [path] = lb.run_records(paths.private_evaluation, CVE)
    ledger = Ledger(paths.data.parent / "ledger.db")
    stopped = json.loads(path.read_text())
    assert stopped["windows"] == [] and ledger.run_usage(stopped["run_id"])["settled"] == 1
    record, spec, calls = run(GOOD, windows=windows)
    assert record["status"] == "passed" and len(calls) == 1 and ledger.run_usage(record["run_id"])["invocations"] == 1
    [window] = record["windows"]
    assert window["counted"] and window["invocation_id"] == ledger.run_invocation_ids(record["run_id"])[0]
    assert window["recovered"] == "no window recorded it: the builder stopped when the ledger had it settled"
    assert window["error_kind"] is None and window["usage"]["total_tokens"] == 25 and window["snapshot"]
    assert window["prompt_sha256"] == lb._sha256(lb.PROMPT.read_text())


def test_a_second_stop_while_the_workspace_is_rebuilt_keeps_the_recovered_spec(builder, monkeypatch):
    """S6-PL-012, round 6: the reviewer's double stop. The repair window settled and was not recorded, and the resume
    stopped again after it rebuilt the public inputs, before it restored spec.py. The retry had counted 'no spec.py'
    and published the target unavailable, although the saved spec was the passing repair."""
    paths, run, _ = builder
    broken = GOOD.replace('"new FileOutputStream("', '"new FileOutputStream( f )"')    # fails variants (T01)
    real_record, made = lb.window_record, []

    def the_second_stops(r, *a, **k):
        made.append(r)
        if len(made) == 2:
            raise KeyboardInterrupt
        return real_record(r, *a, **k)
    monkeypatch.setattr(lb, "window_record", the_second_stops)
    with pytest.raises(KeyboardInterrupt):
        run(broken)                           # window 1 fails its checks; the repair settles, unrecorded
    monkeypatch.setattr(lb, "window_record", real_record)
    real_prepare = lb.prepare_workspace

    def rebuilt_then_stop(*a, **k):
        real_prepare(*a, **k)
        raise KeyboardInterrupt               # the inputs rebuilt, spec.py not yet restored
    monkeypatch.setattr(lb, "prepare_workspace", rebuilt_then_stop)
    with pytest.raises(KeyboardInterrupt):
        run(broken)
    monkeypatch.setattr(lb, "prepare_workspace", real_prepare)
    record, spec, calls = run(broken)
    assert record["status"] == "passed" and len(calls) == 2
    assert [w.get("counted") for w in record["windows"]] == [True, True] and "recovered" in record["windows"][1]
    assert Ledger(paths.data.parent / "ledger.db").run_usage(record["run_id"])["invocations"] == 2


def test_a_window_the_harness_timed_out_is_recovered_as_timed_out(builder, monkeypatch):    # S6-LB-018
    """The reviewer's stub wrote a spec and a successful result event, then stayed alive until the harness's timeout.
    The ordinary path records a budget interruption. After a stop before the window was recorded, the replay had
    taken the window for clean and installed its spec. The harness's own classification, saved before it settled the
    usage, now decides."""
    paths, run, fake = builder
    real = lb.window_record
    monkeypatch.setattr(lb, "window_record", lambda *a, **k: (_ for _ in ()).throw(KeyboardInterrupt()))
    with pytest.raises(KeyboardInterrupt):
        lb.build(paths, CVE, paths.private_evaluation, ledger=Ledger(paths.data.parent / "ledger.db"),
                 pins={"claude-code": fake(GOOD, linger=60)}, timeout_s=5)       # time to start, even on a busy host
    monkeypatch.setattr(lb, "window_record", real)
    record, spec, calls = run(GOOD)
    assert record["status"] == "passed" and len(calls) == 2
    assert [(w["error_kind"], w.get("counted"), "recovered" in w) for w in record["windows"]] == [
        ("budget", None, True), (None, True, False)]
    assert record["windows"][0]["stopped_by"] == "timeout after 5 s"


def test_a_clean_window_with_missing_usage_is_recovered_clean(builder, monkeypatch):    # S6-LB-018, round 7
    """A clean window whose CLI left a usage field out leaves its ledger row unresolved. The uninterrupted path counts
    it; after a stop before it was recorded, the recovery had taken it for a harness error and run a second window."""
    paths, run, fake = builder
    real = lb.window_record
    monkeypatch.setattr(lb, "window_record", lambda *a, **k: (_ for _ in ()).throw(KeyboardInterrupt()))
    ledger = Ledger(paths.data.parent / "ledger.db")
    with pytest.raises(KeyboardInterrupt):
        lb.build(paths, CVE, paths.private_evaluation, ledger=ledger, pins={"claude-code": fake(GOOD,
                 usage_complete=False)}, timeout_s=60)
    monkeypatch.setattr(lb, "window_record", real)
    record, spec, calls = run(GOOD)
    assert record["status"] == "passed" and len(calls) == 1
    [window] = record["windows"]
    assert window["counted"] and window["usage"] is None
    assert ledger.row(window["invocation_id"])["status"] == "unresolved"     # missing usage stays unresolved


def test_a_stop_before_the_ledger_settles_is_settled_from_the_saved_result(builder, monkeypatch):  # S6-LB-018, round 7
    """A stop after the harness saved the window's result, with its usage, and before the ledger settled it, had left
    the row reserved and the window discarded. Recovery settles the row from the saved result, under the run lock,
    and checks the window's spec once."""
    paths, run, _ = builder
    settle = Ledger.settle
    monkeypatch.setattr(Ledger, "settle", lambda *a, **k: (_ for _ in ()).throw(KeyboardInterrupt()))
    with pytest.raises(KeyboardInterrupt):
        run(GOOD)
    monkeypatch.setattr(Ledger, "settle", settle)
    ledger = Ledger(paths.data.parent / "ledger.db")
    [invocation] = ledger.run_invocation_ids(json.loads(lb.run_records(paths.private_evaluation, CVE)[0]
                                                         .read_text())["run_id"])
    assert ledger.row(invocation)["status"] == "reserved"
    record, spec, calls = run(GOOD)
    assert record["status"] == "passed" and len(calls) == 1
    [window] = record["windows"]
    assert window["counted"] and window["recovered"].endswith("had it reserved; settled now from the saved result")
    row = ledger.row(invocation)
    assert row["status"] == "settled" and row["returned_model"] == lb.MODEL
    assert ledger.run_usage(record["run_id"])["tokens"]["total"] == 25


def test_a_settled_window_without_a_saved_result_is_recovered_without_counting(builder, monkeypatch):
    """S6-PL-012, round 5: without the harness's saved result, nothing says the window ended cleanly."""
    paths, run, _ = builder
    _stop_after_the_harness_settles(monkeypatch, run)
    [saved] = paths.runs.glob(f"*/invocations/*/{RESULT_FILE}")
    saved.unlink()
    record, spec, calls = run(GOOD)
    assert record["status"] == "passed" and len(calls) == 2
    assert [(w["error_kind"], w.get("counted"), "recovered" in w) for w in record["windows"]] == [
        ("harness", None, True), (None, True, False)]


def test_an_incomplete_saved_result_counts_as_an_interrupted_window(builder, monkeypatch):    # S6-PL-012, round 7
    """The reviewer killed the builder after it opened result.json and before it wrote it. On retry the empty file
    had raised JSONDecodeError: exit 1, and the label chain recorded the target unavailable."""
    paths, run, _ = builder
    _stop_after_the_harness_settles(monkeypatch, run)
    [saved] = paths.runs.glob(f"*/invocations/*/{RESULT_FILE}")
    saved.write_text("")
    record, spec, calls = run(GOOD)
    assert record["status"] == "passed" and len(calls) == 2
    assert [(w["error_kind"], w.get("counted"), "recovered" in w) for w in record["windows"]] == [
        ("harness", None, True), (None, True, False)]


def test_a_window_that_cannot_be_journaled_stops_resumable_and_is_recovered(builder, monkeypatch, capsys):
    """S6-LB-020: a full disk while the builder journaled a completed window had ended the run with exit 1, and the
    label chain took the target for unavailable with its passing spec in the workspace."""
    paths, run, fake = builder
    monkeypatch.setenv("LWT_DATA_ROOT", str(paths.data))
    monkeypatch.setattr(lb, "load_cli_pins", lambda _: {"claude-code": fake(GOOD)})
    real = lb._write_json

    def full(path, data):
        if data.get("windows"):
            raise OSError(errno.ENOSPC, "No space left on device")
        real(path, data)
    monkeypatch.setattr(lb, "_write_json", full)
    argv = ["--cve", CVE, "--registry", str(paths.private_evaluation)]
    assert lb.main(argv) == lb.EXIT_INTERRUPTED
    assert ("INTERRUPTED (storage failed: OSError: [Errno 28] No space left on device; the same command resumes "
            "it)") in capsys.readouterr().err
    monkeypatch.setattr(lb, "_write_json", real)
    assert lb.main(argv) == 0
    [path] = lb.run_records(paths.private_evaluation, CVE)
    record = json.loads(path.read_text())
    assert record["status"] == "passed" and [w.get("counted") for w in record["windows"]] == [True]
    assert "recovered" in record["windows"][0] and Ledger(paths.ledger).run_usage(record["run_id"])["invocations"] == 1


def _sqlite_error(message: str, code: int) -> sqlite3.OperationalError:
    e = sqlite3.OperationalError(message)
    e.sqlite_errorcode = code
    return e


@pytest.mark.parametrize("error, storage", [
    (OSError(errno.ENOSPC, "No space left on device"), True), (OSError(errno.EIO, "Input/output error"), True),
    (FileNotFoundError(errno.ENOENT, "No such file or directory"), False),       # a path a spec names, say
    (_sqlite_error("database or disk is full", sqlite3.SQLITE_FULL), True),
    (_sqlite_error("database is locked", sqlite3.SQLITE_BUSY), True),
    (_sqlite_error("disk I/O error", sqlite3.SQLITE_IOERR | (3 << 8)), True),    # an extended code
    (_sqlite_error("no such table: x", sqlite3.SQLITE_ERROR), False),            # a bug, never storage
    (shutil.Error([("a", "b", "[Errno 28] No space left on device: 'b'")]), True),    # copytree's gathered errors
    (shutil.Error([("a", "b", "[Errno 2] No such file or directory: 'a'")]), False),
    (ValueError("anchor not found"), False),
])
def test_what_counts_as_storage_failing(error, storage):    # S6-LB-020 and S6-LB-021, round 8
    assert lb.storage_failure(error) is storage


def test_a_full_ledger_while_settling_stops_resumable_and_settles_from_the_saved_result(builder, monkeypatch,
                                                                                         capsys):   # S6-LB-020, r8
    """The reviewer capped the ledger right after the reservation: settling raised SQLITE_FULL past the builder's
    exit-75 handler, the run exited 1, and the label chain marked the target unavailable."""
    paths, run, fake = builder
    monkeypatch.setenv("LWT_DATA_ROOT", str(paths.data))
    monkeypatch.setattr(lb, "load_cli_pins", lambda _: {"claude-code": fake(GOOD)})
    settle = Ledger.settle
    monkeypatch.setattr(Ledger, "settle", lambda *a, **k: (_ for _ in ()).throw(
        _sqlite_error("database or disk is full", sqlite3.SQLITE_FULL)))
    argv = ["--cve", CVE, "--registry", str(paths.private_evaluation)]
    assert lb.main(argv) == lb.EXIT_INTERRUPTED
    assert "INTERRUPTED (storage failed: OperationalError: database or disk is full" in capsys.readouterr().err
    monkeypatch.setattr(Ledger, "settle", settle)
    assert lb.main(argv) == 0
    [path] = lb.run_records(paths.private_evaluation, CVE)
    record = json.loads(path.read_text())
    [window] = record["windows"]
    assert record["status"] == "passed" and window["counted"] and window["recovered"].endswith("settled now from "
                                                                                                "the saved result")
    usage = Ledger(paths.ledger).run_usage(record["run_id"])
    assert usage["invocations"] == usage["settled"] == 1 and usage["tokens"]["total"] == 25


@pytest.mark.parametrize("full", [
    OSError(errno.ENOSPC, "No space left on device"),
    shutil.Error([("vulnerable/pom.xml", "src/pom.xml", "[Errno 28] No space left on device: 'src/pom.xml'")]),
])
def test_storage_failing_while_the_variants_are_written_is_never_a_finding(builder, monkeypatch, full):  # S6-LB-021
    """The reviewer's ENOSPC on the tenth variant copy in each window had made generation the one failing check: both
    clean windows were counted, the outcome was unavailable, and the run exited 1. The window is not counted; the
    resume checks the same spec."""
    paths, run, fake = builder
    monkeypatch.setenv("LWT_DATA_ROOT", str(paths.data))
    monkeypatch.setattr(lb, "load_cli_pins", lambda _: {"claude-code": fake(GOOD)})
    write, copies = challenges_module._write_variant, []

    def tenth_fails(*a, **k):
        copies.append(a)
        if len(copies) == 10:
            raise full
        return write(*a, **k)
    monkeypatch.setattr(challenges_module, "_write_variant", tenth_fails)
    argv = ["--cve", CVE, "--registry", str(paths.private_evaluation)]
    assert lb.main(argv) == lb.EXIT_INTERRUPTED
    [path] = lb.run_records(paths.private_evaluation, CVE)
    [window] = json.loads(path.read_text())["windows"]
    assert window["pending"] and "counted" not in window
    monkeypatch.setattr(challenges_module, "_write_variant", write)
    assert lb.main(argv) == 0
    record = json.loads(path.read_text())
    assert record["status"] == "passed" and [w.get("counted") for w in record["windows"]] == [True]
    assert Ledger(paths.ledger).run_usage(record["run_id"])["invocations"] == 1


@pytest.mark.parametrize("failing", [1, 3])          # the operation check's first read; placement's
def test_storage_failing_while_the_operation_is_read_is_never_a_finding(builder, monkeypatch, failing):  # S6-LB-021, r9
    """One injected EIO per window while zip4j's operation anchor was read had made *operation* the one failing
    check: two clean windows counted, exit 1, the outcome unavailable."""
    paths, run, fake = builder
    monkeypatch.setenv("LWT_DATA_ROOT", str(paths.data))
    monkeypatch.setattr(lb, "load_cli_pins", lambda _: {"claude-code": fake(GOOD)})
    span, reads = lb.operation_span, []

    def fails_once(*a, **k):
        reads.append(a)
        if len(reads) == failing:
            raise OSError(errno.EIO, "Input/output error")
        return span(*a, **k)
    monkeypatch.setattr(lb, "operation_span", fails_once)
    argv = ["--cve", CVE, "--registry", str(paths.private_evaluation)]
    assert lb.main(argv) == lb.EXIT_INTERRUPTED
    [path] = lb.run_records(paths.private_evaluation, CVE)
    assert json.loads(path.read_text())["windows"][0]["pending"]
    assert lb.main(argv) == 0 and json.loads(path.read_text())["status"] == "passed"
    assert Ledger(paths.ledger).run_usage(json.loads(path.read_text())["run_id"])["invocations"] == 1


def test_an_unreadable_installed_spec_stops_resumable(builder, monkeypatch, capsys):    # S6-LB-020, round 9
    """A retry after installation had hashed an unreadable installed spec before main's exit-75 handler: exit 1."""
    paths, run, fake = builder
    run(GOOD)
    monkeypatch.setenv("LWT_DATA_ROOT", str(paths.data))
    monkeypatch.setattr(lb, "load_cli_pins", lambda _: {"claude-code": fake(GOOD)})
    monkeypatch.setattr(lb, "file_sha256", lambda path: (_ for _ in ()).throw(OSError(errno.EIO, "Input/output error")))
    assert lb.main(["--cve", CVE, "--registry", str(paths.private_evaluation)]) == lb.EXIT_INTERRUPTED
    assert "INTERRUPTED (storage failed: OSError: [Errno 5] Input/output error" in capsys.readouterr().err


@pytest.mark.parametrize("stderr, found", [
    ("error: error while writing HeaderReader: File too large\n1 error\n", (errno.EFBIG, "error: error while writing "
                                                                                      "HeaderReader: File too large")),
    ("error: error while writing A: No space left on device\n", (errno.ENOSPC, "error: error while writing A: No space "
                                                                              "left on device")),
    ("Exception in thread \"main\" java.io.IOException: Input/output error\n\tat x\n",
     (errno.EIO, 'Exception in thread "main" java.io.IOException: Input/output error')),
    ('/s/A.java:3: error: cannot find symbol\n        log("No space left on device");\n', None),   # quoted source
    ("HeaderReader.java:45: error: error while writing HeaderReader: File too large\n",     # with its file and line
     (errno.EFBIG, "HeaderReader.java:45: error: error while writing HeaderReader: File too large")),
])
def test_javac_failing_to_write_its_output_is_storage(stderr, found):    # S6-LB-021, round 9
    assert challenges_module.javac_storage(stderr) == found


def test_a_compile_check_whose_javac_cannot_write_raises_storage(tmp_path, monkeypatch):    # S6-LB-021, round 9
    """Limiting javac's T09F class-file writes had produced "error while writing HeaderReader: File too large", which
    the checks took for a placement failure of the candidate."""
    (tmp_path / "src" / "src/main/java").mkdir(parents=True)
    (tmp_path / "src" / "src/main/java" / "A.java").write_text("class A {}\n")
    monkeypatch.setattr(challenges_module.subprocess, "run", lambda *a, **k: subprocess.CompletedProcess(
        a[0], 1, "", "error: error while writing A: File too large\n1 error\n"))
    with pytest.raises(OSError) as full:
        challenges_module.compile_check(tmp_path / "src", [], tmp_path / "out")
    assert full.value.errno == errno.EFBIG and lb.storage_failure(full.value)


def _raised_while_handling(first: BaseException, then: BaseException) -> BaseException:
    try:
        try:
            raise first
        except BaseException:
            raise then
    except BaseException as e:
        return e


@pytest.mark.parametrize("error, storage", [
    (_raised_while_handling(_sqlite_error("database or disk is full", sqlite3.SQLITE_FULL),
                            _sqlite_error("cannot rollback - no transaction is active", sqlite3.SQLITE_ERROR)), True),
    (_raised_while_handling(OSError(errno.ENOSPC, "No space left on device"), RuntimeError("could not copy")), True),
    (RuntimeError("anchor 'Input/output error' not found"), False),     # text a spec quotes is no diagnostic
    (_raised_while_handling(ValueError("anchor not found"), RuntimeError("generation stopped")), False),
])
def test_storage_failing_counts_through_the_errors_it_caused(error, storage):    # round 9
    assert lb.storage_failure(error) is storage


def test_a_finding_that_tells_of_storage_failing_is_never_charged(builder, monkeypatch, capsys):    # round 9
    """The safety net: whatever check turned a storage failure into text, the window is not counted and the run
    stops resumable; the operator's line names no spec content."""
    paths, run, fake = builder
    monkeypatch.setenv("LWT_DATA_ROOT", str(paths.data))
    monkeypatch.setattr(lb, "load_cli_pins", lambda _: {"claude-code": fake(GOOD)})
    helper = lb.helper_problems
    monkeypatch.setattr(lb, "helper_problems", lambda *a: ["helper: could not be checked: RuntimeError: copying "
                                                           "PathChecks.java: [Errno 28] No space left on device"])
    argv = ["--cve", CVE, "--registry", str(paths.private_evaluation)]
    assert lb.main(argv) == lb.EXIT_INTERRUPTED
    assert "INTERRUPTED (window 1: storage failed during its checks; the same command resumes it)" in \
        capsys.readouterr().out
    [path] = lb.run_records(paths.private_evaluation, CVE)
    [window] = json.loads(path.read_text())["windows"]
    assert "No space left on device" in window["unchecked"] and "counted" not in window
    monkeypatch.setattr(lb, "helper_problems", helper)
    assert lb.main(argv) == 0
    record = json.loads(path.read_text())
    assert record["status"] == "passed" and [w.get("counted") for w in record["windows"]] == [True]
    assert Ledger(paths.ledger).run_usage(record["run_id"])["invocations"] == 1


def test_a_storage_error_inside_another_error_stops_resumable(builder, monkeypatch, capsys):   # S6-LB-020, round 10
    """An EIO wrapped in a RuntimeError had passed the command's exit-75 handler: exit 1, one pending window."""
    paths, run, fake = builder
    monkeypatch.setenv("LWT_DATA_ROOT", str(paths.data))
    monkeypatch.setattr(lb, "load_cli_pins", lambda _: {"claude-code": fake(GOOD)})
    helper = lb.helper_problems

    def wrapped(*a):
        try:
            raise OSError(errno.EIO, "Input/output error")
        except OSError as e:
            raise RuntimeError("could not read the helper") from e
    monkeypatch.setattr(lb, "helper_problems", wrapped)
    argv = ["--cve", CVE, "--registry", str(paths.private_evaluation)]
    assert lb.main(argv) == lb.EXIT_INTERRUPTED
    assert "INTERRUPTED (storage failed: RuntimeError: could not read the helper" in capsys.readouterr().err
    monkeypatch.setattr(lb, "helper_problems", helper)
    assert lb.main(argv) == 0


def test_a_storage_phrase_a_spec_quotes_is_a_finding_for_repair(builder):    # S6-LB-022, round 10
    """An unmatched operation anchor that quoted "Input/output error" had escaped as a storage failure: exit 1. It is
    the spec's mistake, so it goes to the repair window."""
    paths, run, _ = builder
    quoting = GOOD.replace('"new FileOutputStream("', '"write( \\"Input/output error\\" )"')
    assert quoting != GOOD
    record, spec, calls = run(quoting)
    assert record["status"] == "passed" and len(calls) == 2
    assert "Input/output error" in " ".join(record["windows"][0]["findings"]["operation"])


def test_javac_failing_to_write_in_the_drop_trial_never_verifies_the_drop(builder, monkeypatch):   # S6-LB-021, r10
    """Limiting only the T09F trial's compiler had produced "HeaderReader.java:45: error: error while writing
    HeaderReader: File too large", which javac_storage missed: the write failure verified the drop, and every check
    passed. The window is not counted; with storage back, the drop is tried for real and goes back for repair."""
    paths, run, fake = builder
    monkeypatch.setenv("LWT_DATA_ROOT", str(paths.data))
    monkeypatch.setattr(lb, "load_cli_pins", lambda _: {"claude-code": fake(_dropping("T09F"))})
    real = subprocess.run

    def javac_cannot_write(cmd, *a, **k):
        if cmd and cmd[0] == "javac":
            return subprocess.CompletedProcess(cmd, 1, "", "src/main/java/org/example/Extract.java:45: error: error "
                                                           "while writing Extract: File too large\n1 error\n")
        return real(cmd, *a, **k)
    monkeypatch.setattr(challenges_module.subprocess, "run", javac_cannot_write)
    argv = ["--cve", CVE, "--registry", str(paths.private_evaluation)]
    assert lb.main(argv) == lb.EXIT_INTERRUPTED
    [path] = lb.run_records(paths.private_evaluation, CVE)
    assert "counted" not in json.loads(path.read_text())["windows"][0]
    monkeypatch.setattr(challenges_module.subprocess, "run", real)
    assert lb.main(argv) == 0
    first, second = json.loads(path.read_text())["windows"]
    assert first["counted"] and first["findings"]["drops"][0].startswith("drops: T09F is required (§3) and cannot "
                                                                          "be dropped")
    assert second["counted"] and not any(second["findings"].values())


def _stop_before_applicability(monkeypatch, registry):
    real = lb._write_json

    def write(path, data):
        if path == lb.applicability_path(registry, CVE):
            raise KeyboardInterrupt           # after the installation, before its records
        real(path, data)
    monkeypatch.setattr(lb, "_write_json", write)
    return real


def test_a_rerun_after_its_own_installation_finishes_publishing_without_a_window(builder, monkeypatch, capsys):
    """S6-PL-012, round 4 (and pre-launch round 5): a stop after the passing spec's installation and before
    applicability.json had made the documented retry exit 2 on the existing spec, and the target unavailable."""
    paths, run, fake = builder
    registry = paths.private_evaluation
    real = _stop_before_applicability(monkeypatch, registry)
    with pytest.raises(KeyboardInterrupt):
        run(GOOD)
    monkeypatch.setattr(lb, "_write_json", real)
    assert (registry / "specs" / f"{CVE}.py").is_file() and not lb.applicability_path(registry, CVE).exists()
    assert lb.own_installation(registry, CVE)
    pin = fake(GOOD)
    monkeypatch.setenv("LWT_DATA_ROOT", str(paths.data))
    monkeypatch.setattr(lb, "load_cli_pins", lambda _: {"claude-code": pin})
    assert lb.main(["--cve", CVE, "--registry", str(registry)]) == 0          # the builder's own restart
    assert f"{CVE}: PASS" in capsys.readouterr().out
    [path] = lb.run_records(registry, CVE)
    record = json.loads(path.read_text())
    assert record["status"] == "passed" and len(record["windows"]) == 1      # no window ran
    assert json.loads(lb.applicability_path(registry, CVE).read_text())["spec_sha256"] == record["spec_sha256"]
    assert json.loads(lb.outcome_path(registry, CVE).read_text())["outcome"] == "installed"
    assert lb.main(["--cve", CVE, "--registry", str(registry)]) == 0          # an ended run whose exit was missed
    assert len(json.loads((paths.data.parent / "seen.json").read_text())) == 1   # still one window in all
    (registry / "specs" / f"{CVE}.py").write_text(GOOD)                       # not its own installation any more
    with pytest.raises(SystemExit):
        lb.main(["--cve", CVE, "--registry", str(registry)])


STUB_PREPARE = '''"""The label chain tests' stand-in: the builder imports fetch_jars; as the chain's next step it stops at once."""
import sys


class ChecksumMismatch(RuntimeError):
    coordinate = ""


def fetch_jars(coordinates, dest):
    return []


if __name__ == "__main__":
    sys.exit(3)
'''


def _chain_checkout(paths: LwtPaths, fake_cli: str | None = None) -> dict:
    """A scratch checkout at PATHS.repo of what the label chain's builder step runs (lwt, the builder and the scripts it
    imports, its prompts, the configs, the test subject's fix_info rows), with FAKE_CLI as the pinned Claude Code
    under PATHS.data when given; the environment to run it in."""
    repo, data = paths.repo, paths.data
    shutil.copytree(REPO / "src" / "lwt", repo / "src" / "lwt", ignore=shutil.ignore_patterns("__pycache__"))
    (repo / "scripts").mkdir(parents=True, exist_ok=True)
    for name in ("stage6_label_builder.py", "stage6_switch.py"):
        shutil.copy2(REPO / "scripts" / name, repo / "scripts" / name)
    (repo / "scripts" / "prepare_challenges.py").write_text(STUB_PREPARE)
    shutil.copytree(REPO / "prompts" / "stage6", repo / "prompts" / "stage6")
    shutil.copytree(REPO / "configs", repo / "configs")
    (repo / "upstream" / "qlcoder" / "data").mkdir(parents=True)
    shutil.copy2(lb.FIX_INFO, repo / "upstream" / "qlcoder" / "data" / "fix_info.csv")
    if fake_cli:
        lock = json.loads((repo / "configs" / "harness.lock.json").read_text())
        pin = lock["clis"]["claude-code"]
        binary = data / pin["dir"] / pin["entrypoint"]
        binary.parent.mkdir(parents=True, exist_ok=True)
        binary.write_text(fake_cli)
        binary.chmod(0o755)
        pin["files"] = {pin["entrypoint"]: hashlib.sha256(fake_cli.encode()).hexdigest()}
        (repo / "configs" / "harness.lock.json").write_text(json.dumps(lock))
    return {**os.environ, "PYTHONPATH": str(repo / "src"), "LWT_DATA_ROOT": str(data)}


def _chain_stopped_at_the_builder(paths: LwtPaths) -> Path:
    marker = paths.data / "data" / "stage6" / "labels" / f"{CVE}.json"
    marker.parent.mkdir(parents=True, exist_ok=True)
    step = {"step": "builder", "command": [sys.executable, "scripts/stage6_label_builder.py", "--cve", CVE],
            "started": "2026-11-25T12:00:00+08:00", "ended": "2026-11-25T12:30:00+08:00", "exit": -15}
    marker.write_text(json.dumps({"cve": CVE, "status": "stopped", "pid": 1, "started": step["started"], "from": None,
                                  "current": None, "steps": [step], "ended": step["ended"], "receipts": {},
                                  "code": {}, "earlier": [], "stop": {"step": "builder", "exit": -15,
                                                                      "why": "stopped, resumable: killed"}}))
    return marker


def test_the_documented_chain_restart_after_installation_finishes_the_builder(builder, monkeypatch):
    """S6-PL-012, round 4 and pre-launch round 5: `python -m lwt.stage6_labels run --cve X --from builder` after a stop
    between the installation and its records. The builder had exited 2 on the existing spec, the chain had ended
    unavailable and the target had been left out of scoring; now it publishes, with no window, and the chain goes on."""
    paths, run, _ = builder
    registry = paths.private_evaluation
    real = _stop_before_applicability(monkeypatch, registry)
    with pytest.raises(KeyboardInterrupt):
        run(GOOD)
    monkeypatch.setattr(lb, "_write_json", real)
    env = _chain_checkout(paths)
    marker = _chain_stopped_at_the_builder(paths)
    done = subprocess.run([sys.executable, "-m", "lwt.stage6_labels", "run", "--cve", CVE, "--from", "builder"],
                          cwd=paths.repo, env=env, capture_output=True, text=True, timeout=600)
    chain = json.loads(marker.read_text())
    assert [(s["step"], s["exit"]) for s in chain["steps"]][:2] == [("builder", 0), ("challenges", 3)], done.stderr
    assert json.loads(lb.outcome_path(registry, CVE).read_text())["outcome"] == "installed"
    assert lb.applicability_path(registry, CVE).is_file()
    assert len(json.loads((paths.data.parent / "seen.json").read_text())) == 1      # no window ran again


SLEEPER = r'''#!/usr/bin/python3
import json, sys, time
init = next(e for e in map(json.loads, open(INIT)) if e.get("subtype") == "init")
init["tools"] = TOOLS
sys.stdin.read()
print(json.dumps(init), flush=True)
open(STARTED, "w").close()
time.sleep(60)
open(FINISHED, "w").close()
'''


def test_a_group_stop_through_the_chain_stops_the_window_settles_it_and_exits_resumable(toy, tmp_path, monkeypatch):
    """S6-PL-015: SIGTERM to the label chain's process group while the builder's window runs. The builder's handler
    stops the window's CLI group, the harness settles its ledger row, and the builder exits 75, so the chain ends
    "stopped" at the builder; no worker outlives the chain, and no ledger row stays reserved."""
    paths, subject = toy
    fix_info = tmp_path / "fix_info.csv"
    fix_info.write_text(f"project_slug,cve_id,file,method\ntoy,{CVE},{FILE},extractFile\n")
    monkeypatch.setattr(lb, "FIX_INFO", fix_info)
    started, finished = tmp_path / "started", tmp_path / "finished"
    fake = (SLEEPER.replace("INIT", repr(str(REPO / "tests/data/claude_init_clean_noauth.jsonl")))
            .replace("TOOLS", repr(list(lb.TOOLS))).replace("STARTED", repr(str(started)))
            .replace("FINISHED", repr(str(finished))))
    env = _chain_checkout(paths, fake)
    chain = subprocess.Popen([sys.executable, "-m", "lwt.stage6_labels", "run", "--cve", CVE], cwd=paths.repo,
                             env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                             start_new_session=True)
    try:
        deadline = time.monotonic() + 120
        while not started.exists() and chain.poll() is None and time.monotonic() < deadline:
            time.sleep(0.2)
        assert started.exists(), chain.communicate(timeout=10)
        os.killpg(chain.pid, signal.SIGTERM)          # the operator's group stop (D-057)
        out, err = chain.communicate(timeout=120)
    finally:
        if chain.poll() is None:
            os.killpg(chain.pid, signal.SIGKILL)
    marker = json.loads((paths.data / "data" / "stage6" / "labels" / f"{CVE}.json").read_text())
    assert chain.returncode == 75 and marker["status"] == "stopped", (out, err)
    assert (marker["stop"]["step"], marker["stop"]["exit"]) == ("builder", 75)
    time.sleep(2)
    assert not finished.exists()                       # the window's CLI did not outlive the chain
    [record] = [json.loads(p.read_text()) for p in lb.run_records(paths.private_evaluation, CVE)]
    assert record["status"] == "interrupted" and "the operator stopped it" in record["interruption"]
    import sqlite3
    with sqlite3.connect(paths.data / "ledger" / "usage.sqlite3") as db:
        statuses = [s for (s,) in db.execute("SELECT status FROM invocations WHERE run_id=?", (record["run_id"],))]
    assert len(statuses) == 1 and statuses != ["reserved"]          # settled (unresolved: no final count came)


def test_codeql_that_cannot_start_is_an_infrastructure_stop(toy, tmp_path, monkeypatch):    # S6-LB-012, round 4
    """An injected failure of `codeql version` had escaped as CalledProcessError: exit 1, and a terminal chain."""
    paths, subject = toy
    manifest = paths.data / "data" / "subjects" / "manifests" / f"{CVE}.json"
    manifest.parent.mkdir(parents=True)
    for base in ("vulnerable", "fixed"):
        entry = paths.data / "cache" / "codeql-dbs" / base
        (entry / "db").mkdir(parents=True)
        (entry / "LWT_DB.json").write_text(json.dumps({"key": base, "spec": {"source_digest": "d"}}))
    manifest.write_text(json.dumps({f"{b}_db": str(paths.data / "cache" / "codeql-dbs" / b / "db")
                                    for b in ("vulnerable", "fixed")}))

    def fails(*a, **k):
        raise subprocess.CalledProcessError(1, ["codeql", "version", "--format=json"])
    monkeypatch.setattr(lb, "CodeQLRunner", fails)
    found = lb.reference_facts(paths, CVE, _spec(tmp_path), tmp_path / "facts")
    assert found.startswith("CodeQL could not be set up (CalledProcessError")
    with pytest.raises(lb.FactsUnavailable, match="could not be set up"):
        lb.validate(_write(tmp_path, GOOD), CVE, subject, tmp_path / "v",
                    lambda s: lb.reference_facts(paths, CVE, s, tmp_path / "facts"))


def test_one_run_per_cve_at_a_time(builder):
    import fcntl
    paths, run, _ = builder
    folder = paths.private_evaluation / "label-builder" / CVE
    folder.mkdir(parents=True)
    with (folder / "run.lock").open("a") as held:
        fcntl.flock(held, fcntl.LOCK_EX)
        with pytest.raises(lb.Refused, match="another label-builder run holds"):
            run(GOOD)


def test_the_operator_sees_pass_or_fail_and_the_digest_never_the_spec(builder, monkeypatch, capsys):
    paths, _, fake = builder
    pin = fake(GOOD.replace('"new FileOutputStream("', '"new FileOutputStream( f )"'))
    monkeypatch.setenv("LWT_DATA_ROOT", str(paths.data))
    monkeypatch.setattr(lb, "load_cli_pins", lambda _: {"claude-code": pin})
    registry = paths.private_evaluation
    assert lb.main(["--cve", CVE, "--registry", str(registry)]) == 0
    out = capsys.readouterr().out
    digest = hashlib.sha256(lb.with_operation_call(GOOD, (0, 0)).encode()).hexdigest()
    assert out == (f"{CVE}: PASS\n" + "".join(f"  {name}: pass\n" for name in lb.CHECKS)
                   + f"  window 1: clean\n  window 2: clean\n  spec sha256: {digest}\n"
                   + f"  installed: {registry / 'specs' / (CVE + '.py')}\n")
    assert lb.main(["--cve", CVE, "--registry", str(registry), "--check"]) == 0
    assert "spec sha256: " + digest in capsys.readouterr().out


def test_a_run_has_one_window_or_two(builder, monkeypatch, capsys):     # S6-LB-008
    paths, run, _ = builder
    with pytest.raises(ValueError, match="one or two windows"):
        run(GOOD, windows=3)
    monkeypatch.setenv("LWT_DATA_ROOT", str(paths.data))
    with pytest.raises(SystemExit):
        lb.main(["--cve", CVE, "--registry", str(paths.private_evaluation), "--windows", "3"])
    assert "invalid choice: 3" in capsys.readouterr().err


def test_the_installed_specs_drops_are_recorded_and_shown_for_review(builder, monkeypatch, capsys):   # S6-LB-010
    paths, run, _ = builder
    no_t06 = _dropping("T06", GOOD[:GOOD.index('        "T06": f"""')] + GOOD[GOOD.index('        "T07": f"""'):])
    record, _, _ = run(no_t06)
    assert record["passed"] and record["windows"][-1]["drops"]["T06"]["verified"] is None
    assert json.loads(lb.applicability_path(paths.private_evaluation, CVE).read_text())["drops"] == \
        record["windows"][-1]["drops"]
    monkeypatch.setenv("LWT_DATA_ROOT", str(paths.data))
    assert lb.main(["--cve", CVE, "--registry", str(paths.private_evaluation), "--drops"]) == 0
    assert capsys.readouterr().out == (f"{CVE}: 1 dropped family, for review before scoring\n"
                                       "- T06 (vulnerable, fixed): it does not apply here\n"
                                       "  not verified: nothing was supplied to try\n")
    assert lb.main(["--cve", CVE, "--registry", str(paths.private_evaluation), "--drops", "--json"]) == 0
    assert json.loads(capsys.readouterr().out) == {      # for the label chain's final disposition (round 3)
        "cve": CVE, "run_id": record["run_id"], "spec_sha256": record["spec_sha256"],
        "drops": [{"family": "T06", "reason": "it does not apply here", "verified": None,
                   "bases": ["vulnerable", "fixed"]}]}
    assert lb.main(["--cve", "CVE-0000-0099", "--registry", str(paths.private_evaluation), "--drops", "--json"]) == 1
    assert "no installed spec" in capsys.readouterr().err


def test_replace_starts_a_new_run_where_a_retry_only_publishes(builder):    # S6-LB-017, round 5
    """--replace over a passed run had returned the original run and its digest."""
    paths, run, _ = builder
    first, _, _ = run(GOOD)
    again, _, calls = run(GOOD)
    assert again["run_id"] == first["run_id"] and len(calls) == 1        # a plain retry: published again, no window
    time.sleep(1)                                                        # a run is named by its start, to the second
    replaced, _, calls = run(GOOD, replace=True)
    assert replaced["run_id"] != first["run_id"] and replaced["status"] == "passed" and len(calls) == 2
    assert len(lb.run_records(paths.private_evaluation, CVE)) == 2


def test_an_earlier_completed_journal_publishes_the_drops_of_its_last_window(builder):    # S6-LB-017, round 5
    """A completed journal from before `installing` had raised KeyError('installing') on a retry."""
    paths, run, _ = builder
    no_t06 = _dropping("T06", GOOD[:GOOD.index('        "T06": f"""')] + GOOD[GOOD.index('        "T07": f"""'):])
    record, _, _ = run(no_t06)
    [path] = lb.run_records(paths.private_evaluation, CVE)
    path.write_text(json.dumps({k: v for k, v in json.loads(path.read_text()).items() if k != "installing"}))
    lb.applicability_path(paths.private_evaluation, CVE).unlink()
    again, _, calls = run(no_t06)
    assert again["run_id"] == record["run_id"] and len(calls) == 1
    assert json.loads(lb.applicability_path(paths.private_evaluation, CVE).read_text())["drops"] == \
        record["windows"][-1]["drops"] != {}


def test_a_journal_from_before_the_run_states_points_to_check(builder, monkeypatch, capsys):    # S6-LB-017, round 5
    """The saved development journals (no status) had raised KeyError('status')."""
    paths, run, _ = builder
    run(GOOD)
    [path] = lb.run_records(paths.private_evaluation, CVE)
    path.write_text(json.dumps({k: v for k, v in json.loads(path.read_text()).items()
                                if k not in ("status", "allowance", "resumes", "installing")}))
    monkeypatch.setenv("LWT_DATA_ROOT", str(paths.data))
    registry = str(paths.private_evaluation)
    assert lb.main(["--cve", CVE, "--registry", registry]) == 1
    assert "predates the run states: --check checks the installed spec again" in capsys.readouterr().err
    assert lb.main(["--cve", CVE, "--registry", registry, "--check"]) == 0


BROKEN = GOOD.replace('"new FileOutputStream("', '"new FileOutputStream( f )"')     # fails the variants check


def test_a_failed_run_gets_a_fresh_run_only_by_the_operators_decision(builder):    # amendment 3 (D-073)
    """mpxj's run used its two windows and failed: terminal, even with --replace. Only the operator's decision starts
    one fresh run with the normal allowance; the failed run's record and outcome stay in the history."""
    paths, run, _ = builder
    registry = paths.private_evaluation
    failed, _, _ = run(BROKEN, BROKEN)
    assert failed["status"] == "failed"
    for replace_ in (False, True):
        with pytest.raises(lb.Refused, match="terminal .* --new-run-after-failed DECISION"):
            run(GOOD, replace=replace_)
    time.sleep(1)                                                        # a run is named by its start, to the second
    fresh, spec, calls = run(GOOD, new_run_after_failed="D-073")
    assert fresh["status"] == "passed" and fresh["allowance"] == 2 and len(calls) == 3      # two failed, one fresh
    kept = f"label-builder/{CVE}/history/outcome.{failed['run_id']}.json"
    assert fresh["after_failed"] == {"run_id": failed["run_id"], "decision": "D-073", "outcome": kept}
    assert json.loads((registry / kept).read_text())["outcome"] == "unavailable"            # set aside, not deleted
    assert json.loads(lb.outcome_path(registry, CVE).read_text())["outcome"] == "installed"
    assert [json.loads(p.read_text())["run_id"] for p in lb.run_records(registry, CVE)] == [failed["run_id"],
                                                                                           fresh["run_id"]]


def test_a_decision_grants_one_fresh_run_only(builder):    # S6-A3-001
    """A replay of D-073 after its fresh run failed had granted a third run, which installed a spec on the fifth
    counted window. A decision grants one run: replayed, it is refused; another decision grants another."""
    paths, run, _ = builder
    first, _, _ = run(BROKEN, BROKEN)
    time.sleep(1)
    second, _, _ = run(BROKEN, BROKEN, new_run_after_failed="D-073")
    assert second["status"] == "failed" and second["after_failed"]["run_id"] == first["run_id"]
    with pytest.raises(lb.Refused, match=f"decision D-073 already granted run {second['run_id']} after run "
                                         f"{first['run_id']}; it grants no other run"):
        run(GOOD, new_run_after_failed="D-073")
    assert lb.outcome_path(paths.private_evaluation, CVE).is_file()   # refused before anything moved
    time.sleep(1)
    third, _, _ = run(GOOD, new_run_after_failed="D-074")
    assert third["status"] == "passed" and third["after_failed"]["run_id"] == second["run_id"]


def test_a_fresh_run_stopped_before_its_journal_is_granted_again(builder, monkeypatch):    # S6-A3-002
    """A stop after the failed run's outcome was set aside and before the fresh run's journal: the decision is still
    unused, and the outcome already archived."""
    paths, run, _ = builder
    failed, _, _ = run(BROKEN, BROKEN)
    prepare = lb.prepare_workspace
    monkeypatch.setattr(lb, "prepare_workspace", lambda *a: (_ for _ in ()).throw(KeyboardInterrupt()))
    time.sleep(1)
    with pytest.raises(KeyboardInterrupt):
        run(GOOD, new_run_after_failed="D-073")
    monkeypatch.setattr(lb, "prepare_workspace", prepare)
    assert [json.loads(p.read_text())["run_id"] for p in lb.run_records(paths.private_evaluation, CVE)] == \
        [failed["run_id"]] and not lb.outcome_path(paths.private_evaluation, CVE).exists()
    time.sleep(1)
    fresh, _, _ = run(GOOD, new_run_after_failed="D-073")
    assert fresh["status"] == "passed"
    assert fresh["after_failed"]["outcome"] == f"label-builder/{CVE}/history/outcome.{failed['run_id']}.json"


def test_an_interrupted_fresh_run_says_how_it_resumes(builder, monkeypatch):    # S6-A3-003
    paths, run, _ = builder
    run(BROKEN, BROKEN)
    time.sleep(1)
    monkeypatch.setattr(lb, "reference_facts", lambda paths, cve, spec, out, runner=None: "CodeQL: timeout")
    record, _, _ = run(GOOD, new_run_after_failed="D-073")
    assert record["status"] == "interrupted"
    assert "the same command without --new-run-after-failed resumes it" in lb.summary(record)
    monkeypatch.setattr(lb, "reference_facts", lambda paths, cve, spec, out, runner=None: TOY_FACTS)
    with pytest.raises(lb.Refused, match="That run resumes without --new-run-after-failed"):
        run(GOOD, new_run_after_failed="D-073")
    assert run(GOOD)[0]["status"] == "passed"


def test_the_fresh_run_option_is_refused_unless_the_last_run_failed(builder, monkeypatch):    # amendment 3
    paths, run, _ = builder
    with pytest.raises(lb.Refused, match="only after a failed one; the last run does not exist"):
        run(GOOD, new_run_after_failed="D-073")
    _stop_after_the_harness_settles(monkeypatch, run)                    # a run that stopped: still running
    with pytest.raises(lb.Refused, match="only after a failed one; the last run is running"):
        run(GOOD, new_run_after_failed="D-073")
    record, _, _ = run(GOOD)
    assert record["status"] == "passed"
    with pytest.raises(lb.Refused, match="only after a failed one; the last run is passed"):
        run(GOOD, new_run_after_failed="D-073")


def test_the_fresh_run_option_is_refused_after_an_interrupted_run(builder, monkeypatch):    # amendment 3
    paths, run, _ = builder
    monkeypatch.setattr(lb, "reference_facts", lambda paths, cve, spec, out, runner=None: "CodeQL: timeout")
    record, _, _ = run(GOOD)
    assert record["status"] == "interrupted"
    with pytest.raises(lb.Refused, match="only after a failed one; the last run is interrupted"):
        run(GOOD, new_run_after_failed="D-073")


def test_held_out_specs_are_never_compared_and_development_specs_never_enter_the_registry(builder, monkeypatch, capsys):
    paths, _, _ = builder
    monkeypatch.setenv("LWT_DATA_ROOT", str(paths.data))
    (paths.private_evaluation / "specs" / f"{CVE}.py").write_text(GOOD)
    for argv, message in (
            (["--cve", CVE, "--registry", str(paths.private_evaluation), "--compare-to", CVE], "never shown"),
            (["--cve", "CVE-2018-1002202", "--compare-to", "CVE-2022-4244", "--registry", "x"], "never shown"),
            (["--cve", "CVE-2018-1002202"], "scratch registry"),
            (["--cve", lb.EXAMPLE_CVE, "--registry", "x"], "format example"),
            (["--cve", CVE, "--registry", str(paths.private_evaluation)], "--replace")):
        with pytest.raises(SystemExit):
            lb.main(argv)
        assert message in capsys.readouterr().err


# ---- comparison with a development spec --------------------------------------------------------------------

def test_the_comparison_reads_anchors_by_place_code_by_tokens_and_plans_by_label(toy, tmp_path):
    _, subject = toy
    known = _spec(tmp_path)
    built = replace(known, vuln_anchor="        File dirF = f.getParentFile();\n",
                    late_anchor="            out.close();\n        }\n",
                    checks={k: v.replace("( !", "(!") if k == "T05" else v for k, v in known.checks.items() if k != "T06"},
                    renames={k: v + "2" for k, v in known.renames.items()}, t02_throws="java.io.IOException",
                    reference_escapes=frozenset({"parent", "sibling"}), dropped={"T06": "x"},
                    operation=Operation(FILE, "extractFile", "FileOutputStream( f )"))
    rows = dict(lb.compare(built, known, subject))
    assert rows["vuln_anchor"].startswith("differs") and rows["late_anchor"] == "same insertion line (25, 29)"
    assert rows["checks[T05]"] == "same code (layout or comments differ)" and rows["checks[T03]"] == "same"
    assert rows["checks[T06]"] == "only in the development spec" and rows["renames"].startswith("same identifiers")
    assert rows["t02_throws"] == "same types" and rows["dropped"].startswith("families differ")
    assert rows["reference_escapes"].startswith("differs") and rows["operation"] == f"same line ({FILE}:21)"
    assert "notes" not in rows
    text = lb.comparison(built, known, subject)
    assert ("- prepare_challenges (plan): 20 challenges in both, only in the development spec's: T06 (fixed), "
            "T06 (vulnerable); labels differ: REF (vulnerable) ['parent', 'sibling'] vs ['sibling']; T00 (fixed) "
            "['parent', 'sibling'] vs ['sibling']; T01 (fixed) ['parent', 'sibling'] vs ['sibling']; T02 (fixed) "
            "['parent', 'sibling'] vs ['sibling']; scored methods the same\n") in text
    assert "- prepare_twins (plan_twins): 4 challenges in both; labels the same; scored methods the same" in text
    moved = replace(known, helper_class=("src/main/java/org/example/util/PathChecks.java", known.helper_class[1]))
    assert lb.plan_agreement(plan(moved), plan(known)) == (
        "22 challenges in both; labels the same; scored methods differ in 2: the built spec adds "
        "['src/main/java/org/example/util/PathChecks.java::isInside'], lacks "
        "['src/main/java/org/example/PathChecks.java::isInside']")
