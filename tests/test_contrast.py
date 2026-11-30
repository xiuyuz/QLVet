"""Contrast programs (lwt.contrast): parsing a lifted fixture, grounding it in its patch, the mechanical edits and
their applicability, grading, and the wiring with a fake window, a fake javac and a fake CodeQL runner."""

from __future__ import annotations

import json
import re
import subprocess
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

from lwt import contrast as C
from lwt.codeql_runner import CodeQLError
from lwt.config import REPO_ROOT, LwtPaths
from lwt.schemas import ErrorKind

FIXTURE = """\
package org.example;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;

public class BaseFixture {
    public static void extract(File dir, /*@SOURCE*/ String entryName, byte[] data) throws Exception {
        /*@PRECOND_BEGIN*/
        entryName = entryName.replace('\\\\', '/');
        /*@PRECOND_END*/
        final File f = new File(dir, entryName);
        /*@DECOY*/ File other = new File(dir, "notes.txt");
        /*@CHECK_BEGIN*/
        String canonicalDirPath = dir.getCanonicalPath();
        String canonicalDestPath = f.getCanonicalPath();
        if (!canonicalDestPath.startsWith(canonicalDirPath)) {
            throw new IOException("Entry is outside of the target directory (" + entryName + ")");
        }
        /*@CHECK_END*/
        /*@SINK*/ new FileOutputStream(f);
    }
}
"""

# The method FIXTURE was lifted from, before and after its fix: the fix adds the check (the project's exception and
# layout differ), moves the log line above it and changes the buffer, which the check does not depend on.
BEFORE = """\
    protected void extract( File dir, String entryName, byte[] data )
        throws IOException
    {
        entryName = entryName.replace( '\\\\', '/' );
        final File f = new File( dir, entryName );
        try
        {
            log( "extracting", entryName );
            // old comment
            int buffer = 1024;
            write( f, data, buffer );
        }
        finally
        {
            close();
        }
    }
"""
AFTER = """\
    protected void extract( File dir, String entryName, byte[] data ) throws IOException {
        entryName = entryName.replace( '\\\\', '/' );
        final File f = new File( dir, entryName );
        log( "extracting", entryName );
        // the resolved path must stay inside the destination
        String canonicalDirPath = dir.getCanonicalPath();
        String canonicalDestPath = f.getCanonicalPath();
        if ( !canonicalDestPath.startsWith( canonicalDirPath ) )
        {
            throw new ArchiverException( "Entry is outside of the target directory (" + entryName + ")" );
        }
        try
        {
            int buffer = 65536;
            write( f, data, buffer );
        }
        finally
        {
            close();
        }
    }
"""


def fix_of(*methods: tuple[str | None, str], root: Path | None = None) -> dict:
    """A fix record, as lwt.contrast.fix_record writes it, from (before, after) texts of the fix's methods."""
    return {"fixed_root": None if root is None else str(root), "vulnerable_root": None, "methods": [
        {"where": f"src/main/java/Unpacker.java, method {i}", "file": "src/main/java/Unpacker.java",
         "class": "Unpacker", "method": "extract", "fixed": [1, after.count("\n")],
         "vulnerable": None if before is None else [1, before.count("\n")], "fixed_text": after,
         "vulnerable_text": before} for i, (before, after) in enumerate(methods, 1)]}


FIX = fix_of((BEFORE, AFTER))

VALIDATOR = """\
import java.io.File;
import java.nio.file.Files;

public class BaseFixture {
    public static void write(File dir, /*@SOURCE*/ String name, byte[] data) throws Exception {
        File target = new File(dir, name);
        /*@DECOY*/ String other = "notes.txt";
        /*@CHECK_BEGIN*/
        java.util.Objects.requireNonNull(target.getCanonicalFile());
        /*@CHECK_END*/
        /*@SINK*/ Files.write(target.toPath(), data);
    }
}
"""


def _lines(text: str, *needles: str) -> list[int]:
    return [i for i, line in enumerate(text.split("\n"), 1) if any(n in line for n in needles)]


def test_parse_finds_the_method_the_input_the_marked_lines_and_the_checked_value():
    fx = C.parse(FIXTURE)
    assert (fx.cls, fx.method, fx.source, fx.decoy, fx.checked) == ("BaseFixture", "extract", "entryName", "other", "f")
    assert not any("package" in line for line in fx.lines)                   # the tree has no packages
    assert fx.lines[fx.check[0]].strip() == "/*@CHECK_BEGIN*/" and fx.lines[fx.check[1]].strip() == "/*@CHECK_END*/"
    assert "/*@SINK*/" in fx.lines[fx.sink] and fx.precond is not None
    assert "public static void extract" in fx.lines[fx.first] and fx.lines[fx.last].strip() == "}"
    assert C.input_dependent(fx) == {"entryName", "f"}                         # `other` and `dir` do not depend on it


@pytest.mark.parametrize("bad, why", [
    (FIXTURE.replace("/*@SINK*/ ", ""), "SINK"),
    (FIXTURE.replace("        /*@CHECK_END*/\n", "        /*@CHECK_END*/ int x = 0;\n"), "alone"),
    (FIXTURE + "class Other {}\n", "one top-level class"),
    (FIXTURE.replace("/*@SOURCE*/ ", "").replace("final File f", "/*@SOURCE*/ final File f"), "parameter list"),
    (FIXTURE.replace("/*@DECOY*/", "/*@SNEAKY*/"), "unknown marker"),
    (FIXTURE.replace("new FileOutputStream(f);", "new FileOutputStream(f); f.delete();"),
     "one statement only"),
    (FIXTURE.replace("new FileOutputStream(f);", "java.nio.file.Files.copy(f.toPath(), "
                     "new File(dir, entryName).toPath());"), "derived from the input 2 times"),
])
def test_parse_refuses_markers_not_as_the_prompt_asks(bad, why):
    with pytest.raises(C.FixtureError, match=why):
        C.parse(bad)


ZIP = """\
import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Paths;

public class BaseFixture {
    public static void extract(String outPath, /*@SOURCE*/ String fileName, byte[] data) throws Exception {
        String completePath = outPath + fileName;
        /*@DECOY*/ String otherPath = outPath + "notes.txt";
        /*@CHECK_BEGIN*/
        if (!new File(completePath).getCanonicalPath().startsWith(new File(outPath).getCanonicalPath())) {
            throw new IOException("illegal file name that breaks out of the target directory: " + fileName);
        }
        /*@CHECK_END*/
        /*@SINK*/ Files.write(Paths.get(completePath), data);
    }
}
"""


def test_a_marked_operation_is_bound_to_its_outermost_argument_that_carries_the_input():
    files, entry = C.case(C.parse(ZIP), "BASE_FIXED", "Case03")
    (sink,) = entry["sinks"]
    assert (sink["line"], sink["column"], sink["end_column"], sink["operand"]) == (15, 22, 45, "Paths.get(completePath)")
    inner = C.grade({"forms": [entry], "pairs": []}, [("Case03.java", 15, 32, 44)])        # Paths.get's own argument
    assert inner["forms"]["BASE_FIXED"]["right"] and inner["alerts_unmarked"] == 1      # not the operation's operand
    outer = C.grade({"forms": [entry], "pairs": []}, [("Case03.java", 15, 22, 45)])
    assert not outer["forms"]["BASE_FIXED"]["right"]
    assert C.case(C.parse(FIXTURE), "BASE_VULN", "Case05")[1]["sinks"][0]["operand"] == "f"   # new FileOutputStream(f)
    for receiver_only in ("java.nio.file.Paths.get(completePath).getName(0);",     # the reviewer's WordCase
                          "new java.io.FileOutputStream(completePath).close();", "new File(completePath).delete();"):
        with pytest.raises(C.FixtureError, match="only through the object it is made on"):
            C.parse(ZIP.replace("Files.write(Paths.get(completePath), data);", receiver_only))
    with pytest.raises(C.FixtureError, match="not a call"):
        C.parse(ZIP.replace("Files.write(Paths.get(completePath), data);", "String copy = completePath;"))
    two = C.case(C.parse(ZIP), "TWO_SINKS", "Case10")[1]["sinks"]
    assert [s["operand"] for s in two] == ["Paths.get(completePath)"] * 2 and two[0]["line"] < two[1]["line"]
    assert C.case(C.parse(ZIP.replace("Files.write(Paths.get(completePath), data);", "new File(completePath);")),
                  "BASE_FIXED", "Case01")[1]["sinks"][0]["operand"] == "completePath"     # the constructor's argument
    with pytest.raises(C.FixtureError, match="only through the object it is made on"):
        C.parse(ZIP.replace("Files.write(Paths.get(completePath), data);", "completePath.getBytes();"))
    with pytest.raises(C.FixtureError, match="0 times"):
        C.parse(ZIP.replace("Files.write(Paths.get(completePath), data);", "Files.write(Paths.get(outPath), data);"))


PROBE = """\
public class BaseFixture {
    public static void record(/*@SOURCE*/ String value) throws Exception {
        /*@DECOY*/ String other = "blue";
        /*@CHECK_BEGIN*/
        String normalized = value.trim();
        if (normalized.equals("red")) return;
        /*@CHECK_END*/
        /*@SINK*/ System.out.println(value);
    }
}
"""
PROBE_BEFORE = """\
    public static void record(String value) {
        print(value);
    }
"""
PROBE_AFTER = """\
    public static void record(String value) {
        String normalized = value.trim();
        if (normalized.equals("red")) return;
        print(value);
    }
"""
PROBE_FIX = fix_of((PROBE_BEFORE, PROBE_AFTER))


@pytest.mark.parametrize("operation, operand", [
    ('System.out.println(value + "!");', 'value + "!"'),                       # the reviewer's PrintCase
    ('System.out.println("colour".concat(value));', '"colour".concat(value)'),  # and WrapCase
    ('System.out.printf("%s, %s", value, "x");', "value"),
])
def test_an_operand_keeps_the_literals_at_its_edges(operation, operand):
    fixture = PROBE.replace("System.out.println(value);", operation)
    (sink,) = C.case(C.parse(fixture), "BASE_FIXED", "Case01")[1]["sinks"]
    line = C._MARKER.sub("", fixture).split("\n")[sink["line"] - 1]
    assert sink["operand"] == operand == line[sink["column"] - 1:sink["end_column"] - 1]
    assert C.calls(C.mask('f("a", b)'), C.mask('f("a", b)', literals=True)) == [(1, 8, [(2, 5), (7, 8)])]


def test_a_lift_is_grounded_only_by_a_check_the_fix_adds_in_one_of_its_methods():
    fx = C.parse(FIXTURE)
    assert C.grounding(fx, FIX) == (None, "src/main/java/Unpacker.java, method 1", ())   # layout, a move, a buffer aside
    renamed = C.parse(FIXTURE.replace("void extract(", "void unpackEntry("))
    assert C.grounding(renamed, FIX).why is None                                     # the entry method may be renamed
    other_check = fix_of((BEFORE, AFTER.replace("!canonicalDestPath.startsWith( canonicalDirPath )", "!f.exists()")))
    assert "not code the fix adds inside one of its methods" in C.grounding(fx, other_check).why
    already = fix_of((AFTER, AFTER))                                                 # the check was there before
    assert "not code the fix adds" in C.grounding(fx, already).why
    # S6-C02: a check the patch adds in another method (zt-zip's transformEntry) is no fix method's change.
    elsewhere = fix_of((BEFORE, BEFORE.replace("int buffer = 1024;", "int buffer = 2048;")))
    assert "not code the fix adds inside one of its methods" in C.grounding(fx, elsewhere).why
    both = fix_of((BEFORE, BEFORE.replace("int buffer = 1024;", "int buffer = 2048;")), (BEFORE, AFTER))
    assert C.grounding(fx, both) == (None, "src/main/java/Unpacker.java, method 2", ())
    # S6-C13: what the fix rewrites matters only where it touches what the check or the operation depends on.
    operation = fix_of((BEFORE, AFTER.replace("write( f, data, buffer );", "write( f.toPath(), data, buffer );")))
    why = C.grounding(fx, operation).why
    assert "rewrites or removes `write ( f , data , buffer ) ;`" in why and "uses f," in why
    preparation = fix_of((BEFORE, AFTER.replace("new File( dir, entryName )", "new File( dir, entryName.trim() )")))
    assert "rewrites or removes `final File f = new File ( dir , entryName ) ;`" in C.grounding(fx, preparation).why
    assert C.grounding(fx, fix_of((None, AFTER))).why is None                     # a method the fix adds


CARRIED = """\
public class BaseFixture {
    public static void record(/*@SOURCE*/ String value) throws Exception {
        /*@DECOY*/ String other = "blue";
        /*@CHECK_BEGIN*/
        if (Text.isBlank(value)) return;
        /*@CHECK_END*/
        /*@SINK*/ System.out.println(value);
    }

    static class Text {
        public static boolean isBlank(String s) {
            return s == null || s.trim().isEmpty();
        }
    }
}
"""


def _helper_tree(root: Path) -> None:
    """A fixed tree whose org.x.Text is the project class CARRIED copies (with javadoc and more members)."""
    (root / "src" / "main" / "java" / "org" / "x").mkdir(parents=True)
    (root / "src" / "main" / "java" / "org" / "x" / "Text.java").write_text(
        "package org.x;\n\n/** Text helpers. */\npublic final class Text {\n    private Text() {}\n\n"
        "    /** Whether S is null or blank. */\n    public static boolean isBlank(String s) {\n"
        "        return s == null || s.trim().isEmpty();\n    }\n\n    public static String dot() { return \".\"; }\n}\n")


def test_a_project_class_the_check_uses_must_be_carried_as_a_copy_from_the_fixed_version(tmp_path):
    _helper_tree(tmp_path)
    before = "    void record(String value) {\n        print(value);\n    }\n"
    after = "    void record(String value) {\n        if (Text.isBlank(value)) return;\n        print(value);\n    }\n"
    assert C.grounding(C.parse(CARRIED), fix_of((before, after), root=tmp_path)).why is None   # the pinned member
    changed = CARRIED.replace("s.trim().isEmpty()", "s.isEmpty()")
    assert "the fixture's Text is not the project's" in C.grounding(C.parse(changed), fix_of((before, after),
                                                                                          root=tmp_path)).why
    assert "has no source of it (a dependency" in C.grounding(C.parse(CARRIED), fix_of((before, after))).why
    files, _ = C.case(C.parse(CARRIED), "HELPER_BOOL", "Case03")          # the helper reaches it through its form
    assert "return !(Case03.Text.isBlank(value));" in files["Case03Helper.java"]


COPY = """\
public class BaseFixture {
    public static void handle(String outPath, /*@SOURCE*/ String entryName) throws Exception {
        String fileName = entryName;
        String completePath = outPath + fileName;
        /*@DECOY*/ String other = outPath + "safe.txt";
        /*@CHECK_BEGIN*/
        if (!completePath.startsWith(outPath)) {
            throw new Exception("out");
        }
        /*@CHECK_END*/
        /*@SINK*/ System.out.println(completePath);
    }
}
"""
COPY_BEFORE = """\
    void initExtractFile(FileHeader fileHeader, String outPath) {
        if (fileHeader.isDirectory()) {
            String fileName = fileHeader.getFileName();
            if (fileName == null) return;
            String completePath = outPath + fileName;
            mkdirs(completePath);
        }
    }
"""
COPY_AFTER = """\
    void initExtractFile(FileHeader fileHeader, String outPath) {
        String fileName = fileHeader.getFileName();
        String completePath = outPath + fileName;
        if (!completePath.startsWith(outPath)) {
            throw new ZipException("out");
        }
        if (fileHeader.isDirectory()) {
            if (fileName == null) return;
            mkdirs(completePath);
        }
    }
"""


def test_an_unmodified_copy_of_the_input_stands_for_the_projects_declaration_of_it():
    fix = fix_of((COPY_BEFORE, COPY_AFTER))          # zip4j's shape: the fix moves the input's declaration up
    assert C.grounding(C.parse(COPY), fix).why is None                              # dev-v7's first zip4j lift
    for copy, why in (("String fileName = entryName.trim();", "computes fileName"),  # a transformation: exact
                      ("Object fileName = entryName;", "computes fileName"),          # another type
                      ("entryName = entryName.trim(); String fileName = entryName;", "computes fileName")):
        assert why in C.grounding(C.parse(COPY.replace("String fileName = entryName;", copy)), fix).why, copy
    trimmed = fix_of((COPY_BEFORE, COPY_AFTER.replace("        String completePath",
                                                      "        fileName = fileName.trim();\n        String completePath")))
    assert "assigns the input, `fileName = fileName . trim ( ) ;`" in C.grounding(C.parse(COPY), trimmed).why
    kept = COPY.replace("        String completePath", "        fileName = fileName.trim();\n        String completePath")
    g = C.grounding(C.parse(kept), trimmed)            # reproduced, the copy's transformation counts as the input's
    assert g.why is None and g.restore == (3,)
    # Round 5's control: the project's declaration transforms the input, so a plain copy is not it.
    before = "    static void record(String value) {\n        print(value);\n        String normalized = value.trim();\n" \
             "        log(normalized);\n    }\n"
    after = "    static void record(String value) {\n        String normalized = value.trim();\n" \
            '        if (normalized.equals("red")) return;\n        print(value);\n        log(normalized);\n    }\n'
    copy = PROBE.replace('        /*@DECOY*/', '        String normalized = value;\n        /*@DECOY*/').replace(
        "        String normalized = value.trim();\n", "")
    assert "the fix computes normalized as `String normalized = value . trim ( ) ;`, the fixture as `String " \
           "normalized = value ;`" in C.grounding(C.parse(copy), fix_of((before, after))).why
    assert "fileName.trim()" not in C.case(replace(C.parse(kept), restore=g.restore), "BASE_VULN", "Case05")[0][
        "Case05.java"]


ASSIGNED = """\
public class BaseFixture {
    public static void record(/*@SOURCE*/ String value) throws Exception {
        value = value.trim();
        /*@DECOY*/ String other = "blue";
        /*@CHECK_BEGIN*/
        if (value.equals("red")) return;
        /*@CHECK_END*/
        if (value.isEmpty()) return;
        /*@SINK*/ System.out.println(value);
    }
}
"""


def test_base_vuln_also_removes_an_assignment_to_the_input_that_the_fix_adds():
    before = ("    public static void record(String value) throws Exception {\n        if (value.isEmpty()) return;\n"
              "        System.out.println(value);\n    }\n")
    after = before.replace("        if (value.isEmpty())",
                           '        value = value.trim();\n        if (value.equals("red")) return;\n'
                           "        if (value.isEmpty())")
    g = C.grounding(C.parse(ASSIGNED), fix_of((before, after)))                    # the reviewer's source-assignment
    assert g == (None, "src/main/java/Unpacker.java, method 1", (2,))
    files, entry = C.case(replace(C.parse(ASSIGNED), restore=g.restore), "BASE_VULN", "Case05")
    assert "trim" not in files["Case05.java"] and "if (value.isEmpty()) return;" in files["Case05.java"]
    assert "without line 3, the assignment to the input the fix adds;" in entry["why"]
    moved = before.replace("        if (value.isEmpty())", "        value = value.trim();\n        if (value.isEmpty())")
    assert C.grounding(C.parse(ASSIGNED), fix_of((moved, after))).restore == ()       # made before the fix too
    split = ASSIGNED.replace("        value = value.trim();", "        value =\n            value.trim();")
    assert C.grounding(C.parse(split), fix_of((before, after))) == (None, "src/main/java/Unpacker.java, method 1", None)
    with pytest.raises(C.Skip, match="cannot be removed by lines alone"):
        C.case(replace(C.parse(split), restore=None), "BASE_VULN", "Case05")
    # The reviewer's control: the method before the fix appends one suffix, the fixed one two. The added occurrence
    # cannot be told from the historical one, so BASE_VULN is not made (S6-C15, round 4).
    old = before.replace("        if (value.isEmpty())", '        value = value + "x";\n        if (value.isEmpty())')
    new = old.replace("        if (value.isEmpty())",
                      '        value = value + "x";\n        if (value.equals("redxx")) return;\n        if (value.isEmpty())')
    twice = (ASSIGNED.replace("        value = value.trim();\n", '        value = value + "x";\n        value = value + "x";\n')
             .replace('value.equals("red")', 'value.equals("redxx")'))
    assert C.grounding(C.parse(twice), fix_of((old, new))) == (None, "src/main/java/Unpacker.java, method 1", None)
    # Round 5: the added occurrence inside the check goes with it; one before it, as before the fix, stays.
    inside = twice.replace('        value = value + "x";\n        value = value + "x";\n', '        value = value + "x";\n') \
                  .replace('        if (value.equals("redxx")) return;', '        value = value + "x";\n        if (value.equals("redxx")) return;')
    g = C.grounding(C.parse(inside), fix_of((old, new)))
    assert g.why is None and g.restore == ()
    assert C.case(replace(C.parse(inside), restore=g.restore), "BASE_VULN", "Case05")[0]["Case05.java"].count(
        'value = value + "x";') == 1                       # as the method before the fix
    only = inside.replace('        value = value + "x";\n        /*@DECOY*/', '        /*@DECOY*/')
    assert C.grounding(C.parse(only), fix_of((old, new))).restore is None     # the historical one is missing


@pytest.mark.parametrize("change, why", [
    (None, None),                                                                    # the reviewer's "Original"
    (("value.trim();", 'value + "!";'), "not code the fix adds"),                    # the preparation differs
    (('equals("red")', 'equals("blue")'), "not code the fix adds"),                  # literals count
    (('if (normalized.equals("red")) return;', 'if (normalized.equals("red")) System.out.print("");'),
     "not code the fix adds"),                                                       # not the fix's reaction
    (("        /*@CHECK_BEGIN*/\n        String normalized = value.trim();\n",       # the preparation moved out
      '        String normalized = value + "!";\n        /*@CHECK_BEGIN*/\n'), "computes normalized"),
])
def test_grounding_holds_the_check_to_the_fix_literals_preparation_and_reaction_included(change, why):
    fixture = PROBE if change is None else PROBE.replace(*change)
    result = C.grounding(C.parse(fixture), PROBE_FIX).why
    assert result is None if why is None else why in result
    trimmed = fix_of((PROBE_BEFORE, PROBE_AFTER.replace("        String normalized",
                                                        "        value = value.trim();\n        String normalized")))
    assert "assigns the input, `value = value . trim ( ) ;`" in C.grounding(C.parse(PROBE), trimmed).why   # S6-C02
    kept = PROBE.replace("        /*@CHECK_BEGIN*/", "        value = value.trim();\n        /*@CHECK_BEGIN*/")
    assert C.grounding(C.parse(kept), trimmed).why is None
    literal = PROBE.replace('        String normalized = value.trim();\n        if (normalized.equals("red")) return;\n',
                            '        if (value.equals("blue")) return;\n')
    rewritten = fix_of((PROBE_BEFORE.replace("        print", '        if (value.equals("red")) return;\n        print'),
                        PROBE_BEFORE.replace("        print", '        if (value.equals("blue")) return;\n        print')))
    assert 'rewrites or removes `if ( value . equals ( "red" ) ) return ;`' in \
        C.grounding(C.parse(literal), rewritten).why                                 # the reviewer's literal-rewrite
    thrown = fix_of((BEFORE, AFTER.replace("throw new ArchiverException(", "throw new IllegalStateException(")))
    assert C.grounding(C.parse(FIXTURE), thrown).why is None      # a thrown exception may be replaced whole


def test_each_form_is_one_edit_of_the_fixture_with_its_grounds_and_marked_lines():
    fx = C.parse(FIXTURE)
    out = {kind: C.case(fx, kind, f"Case{n:02d}") for n, kind in enumerate(C.KINDS, 1)}
    for kind, (files, entry) in out.items():
        text = files[entry["file"]]
        assert "BaseFixture" not in "".join(files.values()) and "/*@" not in "".join(files.values())
        assert entry["label"] == ("safe" if kind in C.KEEP else "vulnerable" if kind in C.BREAK else "two_sinks")
        assert entry["applicable"] == (kind != "MISSING_PRECOND") and entry["why"]
        for s in entry["sinks"]:                                   # a marked line holds the operation
            assert "new FileOutputStream" in text.split("\n")[s["line"] - 1]
    assert "lifter's claim" in out["MISSING_PRECOND"][1]["why"]
    assert "`if (!canonicalDestPath.startsWith(canonicalDirPath))`" in out["BASE_FIXED"][1]["why"]
    assert "`other`" in out["WRONG_VALUE"][1]["why"] and "`f`" in out["WRONG_VALUE"][1]["why"]
    text = lambda k: out[k][0][out[k][1]["file"]]                 # noqa: E731
    assert [s["must_alert"] for s in out["BASE_FIXED"][1]["sinks"]] == [False]
    assert [s["must_alert"] for s in out["BASE_VULN"][1]["sinks"]] == [True] and "startsWith" not in text("BASE_VULN")
    assert "other.getCanonicalPath()" in text("WRONG_VALUE") and "f.getCanonicalPath()" not in text("WRONG_VALUE")
    assert "boolean outcome = !canonicalDestPath.startsWith(canonicalDirPath);" in text("IGNORED_RESULT")
    assert "throw new" not in text("IGNORED_RESULT")
    after = text("AFTER_SINK")
    assert _lines(after, "new FileOutputStream")[0] < _lines(after, "startsWith")[0]
    assert "replace(" not in text("MISSING_PRECOND")
    two = out["TWO_SINKS"][1]["sinks"]
    assert [s["must_alert"] for s in two] == [True, False] and two[0]["line"] < _lines(text("TWO_SINKS"), "startsWith")[0]
    files, entry = out["HELPER_BOOL"]
    assert "if (!Case03Helper.ok(dir, f)) {" in files["Case03.java"] and "startsWith" not in files["Case03.java"]
    assert "static boolean ok(File dir, File f) throws Exception" in files["Case03Helper.java"]
    assert "return canonicalDestPath.startsWith(canonicalDirPath);" in files["Case03Helper.java"]   # as helpers are
    files, entry = out["HELPER_VOID"]
    assert "Case04Helper.check(dir, f, entryName);" in files["Case04.java"]
    assert "static void check(File dir, File f, String entryName) throws Exception" in files["Case04Helper.java"]
    files, entry = out["HELPER_BOOL_IGNORED"]
    assert "        Case11Helper.ok(dir, f);\n" in files["Case11.java"] and "throw" not in files["Case11.java"].split("{", 2)[2]
    assert "static boolean ok(File dir, File f)" in files["Case11Helper.java"] and entry["label"] == "vulnerable"
    files, entry = out["HELPER_VOID_AFTER"]
    lines = files["Case12.java"].split("\n")
    assert lines.index("        Case12Helper.check(dir, f, entryName);") == entry["sinks"][0]["line"]   # right after it
    assert [s["must_alert"] for s in entry["sinks"]] == [True] and "static void check(" in files["Case12Helper.java"]
    files, entry = out["RENAME"]
    assert entry["source"] != "entryName" and not re.search(r"\b(entryName|canonicalDestPath|f)\b",
                                                            files["Case02.java"].split("public class")[1])
    assert '"Entry is outside of the target directory ("' in files["Case02.java"]     # literals untouched


def test_a_dropped_verdict_is_applicable_only_if_nothing_left_of_the_check_can_reject_the_value():
    assert C.still_rejects("String c = f.getCanonicalPath();\n c.startsWith(d.getCanonicalPath())") is None
    assert "throw" in C.still_rejects("try { x(); } catch (Exception e) { throw e; }")
    assert "java.nio.file.Path.getName(int)" not in C.NON_REJECTING and "java.io.File.toPath()" not in C.NON_REJECTING
    assert "java.lang.String.startsWith(java.lang.String)" in C.NON_REJECTING      # by declaring type and signature
    assert "java.nio.file.Path.startsWith(java.nio.file.Path)" in C.NON_REJECTING
    assert "java.nio.file.Path.startsWith(java.lang.String)" not in C.NON_REJECTING  # converts: InvalidPathException
    assigned = PROBE.replace('        String normalized = value.trim();\n        if (normalized.equals("red")) return;\n',
                             "        value = java.util.Objects.requireNonNull(value);\n")
    with pytest.raises(C.Skip, match="ignoring its result keeps the call"):          # the reviewer's AssignedIgnored
        C.case(C.parse(assigned), "IGNORED_RESULT", "Case07")
    assert C.case(C.parse(PROBE), "IGNORED_RESULT", "Case07")[1]["applicable"]
    reading = FIXTURE.replace("String canonicalDirPath = dir.getCanonicalPath();",
                              "String canonicalDirPath = new File(dir, entryName).getParentFile().getCanonicalPath();")
    files, entry = C.case(C.parse(reading), "WRONG_VALUE", "Case06")              # it reads the input itself
    assert 'File other = new File(dir, "notes.txt"); final String decoyEntryName = "a";' in files["Case06.java"]
    assert "new File(dir, decoyEntryName).getParentFile()" in files["Case06.java"]
    assert "/*@SINK*/" not in files["Case06.java"] and "new FileOutputStream(f);" in files["Case06.java"]
    assert "reads `decoyEntryName`, a neutral value, where it read the input `entryName` itself" in entry["why"]
    derived = reading.replace("        /*@DECOY*/", "        String low = entryName.toLowerCase();\n        /*@DECOY*/"
                              ).replace("new File(dir, entryName).getParentFile()", "new File(dir, low).getParentFile()")
    with pytest.raises(C.Skip, match=r"still reads \['low'\]"):                      # a value derived from it
        C.case(C.parse(derived), "WRONG_VALUE", "Case06")
    bytes_in = FIXTURE.replace("/*@SOURCE*/ String entryName", "/*@SOURCE*/ byte[] entryName").replace(
        "        /*@PRECOND_BEGIN*/\n        entryName = entryName.replace('\\\\', '/');\n        /*@PRECOND_END*/\n", "")
    assert C.case(C.parse(bytes_in.replace("new File(dir, entryName)", "new File(dir, new String(entryName))")),
                  "WRONG_VALUE", "Case06")[1]["applicable"]           # no neutral value needed, none asked for
    alias = PROBE.replace('        /*@DECOY*/ String other = "blue";',                # the reviewer's decoy-alias
                          '        String alias =\n            value;\n        /*@DECOY*/ String other = alias;')
    assert "alias" in C.input_dependent(C.parse(alias))
    with pytest.raises(C.Skip, match="the decoy other depends on the input"):
        C.case(C.parse(alias), "WRONG_VALUE", "Case06")


@pytest.mark.codeql
def test_a_dropped_verdict_needs_every_call_left_on_the_list_by_its_resolved_signature():
    javac = C.javac_path(LwtPaths.from_env())
    assert C.dropped_rejects(C.parse(PROBE), javac) is None                         # String.trim(), String.equals
    optional = PROBE.replace('if (normalized.equals("red")) return;',
                             "if (!java.util.Optional.of(normalized).isPresent()) return;")
    assert "java.util.Optional.of(" in C.dropped_rejects(C.parse(optional), javac)
    named = """\
public class BaseFixture {
    public static void record(/*@SOURCE*/ int index) throws Exception {
        java.nio.file.Path word = java.nio.file.Path.of("blue");
        /*@DECOY*/ int other = 0;
        /*@CHECK_BEGIN*/
        if (word.getName(index).toString().equals("red")) return;
        /*@CHECK_END*/
        /*@SINK*/ System.out.println(index);
    }
}
"""
    assert "java.nio.file.Path.getName(int)" in C.dropped_rejects(C.parse(named), javac)   # the reviewer's bounded name
    inline = PROBE.replace('if (normalized.equals("red")) return;',
                           'if (normalized.equals("red")) throw new IllegalStateException("red");')
    assert C.dropped_rejects(C.parse(inline), javac) is None                         # the reaction is not left running
    assert "java.lang.String.trim()" in {sig for _, sig in C.resolved_calls(C.parse(PROBE).text, javac)}


@pytest.mark.codeql
def test_a_carried_class_compiles_in_every_form_and_rejects_nothing_if_its_own_code_does_not(tmp_path):
    javac = C.javac_path(LwtPaths.from_env())
    fx = C.parse(CARRIED)
    for kind in ("BASE_FIXED", "HELPER_BOOL", "IGNORED_RESULT", "TWO_SINKS"):
        files, _ = C.case(fx, kind, "Case01")
        assert C.javac_errors(files, javac) is None, kind
    assert C.dropped_rejects(fx, javac) is None                              # trim and isEmpty: on the list
    cut = C.parse(CARRIED.replace("s.trim().isEmpty()", "s.substring(1).isEmpty()"))
    assert "BaseFixture.Text.isBlank(java.lang.String)" in C.dropped_rejects(cut, javac)


@pytest.mark.codeql
def test_the_construction_subjects_hand_lifts_ground_where_their_fix_allows():
    """The hand-written lifts of tests/contrast_lifts against the fixes' own methods (S6-C13): one lift per
    construction subject of the split, and two controls. Needs the prepared subjects under the data root."""
    import yaml
    paths = LwtPaths.from_env()
    expected = {
        "CVE-2018-1002200": None, "CVE-2018-1002201": None, "CVE-2018-1002202": None, "CVE-2022-4244": None,
        "CVE-2022-4244-uncanonical": None,           # a preparation the fix left alone is not compared: execution is
        "CVE-2018-1002201-transformEntry": "not code the fix adds inside one of its methods",   # S6-C02's guard
        "CVE-2023-37460": "rewrites or removes `try ( OutputStream out = Files . newOutputStream ( targetFileName",
    }
    lifts = sorted((REPO_ROOT / "tests" / "contrast_lifts").glob("*.java"))
    assert sorted(p.stem for p in lifts) == sorted(expected)
    for path in lifts:
        cve = re.match(r"CVE-\d+-\d+", path.name).group(0)
        why = C.grounding(C.parse(path.read_text()), C.fix_record(paths, cve, public_only=True)).why
        assert why is None if expected[path.stem] is None else expected[path.stem] in why, (path.name, why)
    split = yaml.safe_load((REPO_ROOT / "configs" / "split.yaml").read_text())["subjects"]
    assert {c for c, s in split.items() if s["role"] in ("development", "library_source")} == \
        {p.stem for p in lifts if re.fullmatch(r"CVE-\d+-\d+", p.stem)}


# The library's dev-v5 zip4j lift (runs/l-CVE-2018-1002202-fit1-1-20261122-210619-lift, sha256 3a440c63...): its
# neutral run threw at `monitor.append(..)` while monitor, a StringBuilder, was null.
MONITOR = """\
import java.io.File;
import java.io.FileOutputStream;

public class BaseFixture {

    public static void extract(String outPath, /*@SOURCE*/ String fileName, boolean isDirectory, StringBuilder monitor) throws Exception {
        if (fileName == null) {
            throw new Exception("fileHeader is null");
        }

        try {
            monitor.append(fileName);

            /*@PRECOND_BEGIN*/
            if (!outPath.endsWith(File.separator)) {
                outPath += File.separator;
            }
            /*@PRECOND_END*/

            String completePath = outPath + fileName;
            /*@DECOY*/ String other = outPath + "safe.txt";

            /*@CHECK_BEGIN*/
            if (!new File(completePath).getCanonicalPath().startsWith(new File(outPath).getCanonicalPath())) {
                throw new Exception(
                        "illegal file name that breaks out of the target directory: " + fileName);
            }
            /*@CHECK_END*/

            if (isDirectory) {
                File dir = new File(outPath + fileName);
                if (!dir.exists()) {
                    dir.mkdirs();
                }
            } else {
                File parent = new File(outPath);
                if (!parent.exists()) {
                    parent.mkdirs();
                }
                /*@SINK*/ new FileOutputStream(completePath);
            }
        } catch (Exception e) {
            monitor.append(e.getMessage());
            throw e;
        }
    }
}
"""


@pytest.mark.codeql
def test_the_drivers_give_other_reference_parameters_a_constructed_value(tmp_path):
    from lwt.contrast_labels import DRIVER
    javac = C.javac_path(LwtPaths.from_env())
    assert C.decoy_rejected(C.parse(MONITOR), javac) is None                  # the decoy check now passes
    (tmp_path / "LwtDriver.java").write_text(DRIVER)
    (tmp_path / "Probe.java").write_text(
        "public class Probe {\n    static void run(String in, StringBuilder sb, java.util.List<String> l, int[] xs,\n"
        "            java.util.Map<String, String> m, java.io.OutputStream out, Runnable r) throws Exception {\n"
        "        sb.append(in); l.add(in); m.put(in, in); out.write(xs.length);\n"
        "        if (r != null) throw new IllegalStateException(\"no implementation to construct\");\n    }\n}\n")
    subprocess.run([str(javac), "-d", str(tmp_path / "classes"), str(tmp_path / "LwtDriver.java"),
                    str(tmp_path / "Probe.java")], check=True, capture_output=True)
    cmd, env = C.confined_java(javac, tmp_path, [tmp_path / "classes"], "-cp", str(tmp_path / "classes"),
                               "LwtDriver", "Probe", "run", "0", str(tmp_path / "dest"), "x")
    res = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=120)
    assert res.stdout.split() == ["LWT-INVOKED", "LWT-RETURNED"], res.stdout + res.stderr


@pytest.mark.codeql
def test_a_check_that_reads_the_input_itself_gets_a_neutral_input_decoy_that_must_pass():
    javac = C.javac_path(LwtPaths.from_env())
    zt = C.parse((REPO_ROOT / "tests" / "contrast_lifts" / "CVE-2018-1002201.java").read_text())
    assert C.decoy_rejected(zt, javac) is None             # "a" has no "..": the check lets the decoys through
    strict = zt.text.replace('name.indexOf("..") != -1 && ', '!name.startsWith("x") || ')
    assert "rejects the decoy" in C.decoy_rejected(C.parse(strict), javac)


@pytest.mark.codeql
def test_the_label_check_says_for_each_form_whether_its_label_holds_and_why_not(tmp_path):
    from lwt.contrast_labels import check
    javac = C.javac_path(LwtPaths.from_env())
    fixture = tmp_path / "BaseFixture.java"
    fixture.write_text(FIXTURE)
    m = C.expand(fixture, tmp_path / "faithful", javac, FIX)
    result = check(tmp_path / "faithful" / "src", m, javac)
    applicable = [f["kind"] for f in m["forms"] if f["applicable"]]
    assert result["agree"] == applicable and result["disagree"] == result["unevaluated"] == []
    assert all(c["why"] is None for c in result["classes"] if c["applicable"])
    weak = ("!canonicalDestPath.startsWith(canonicalDirPath)", "canonicalDestPath.isEmpty()")   # protects nothing
    fixture.write_text(FIXTURE.replace(*weak))
    m = C.expand(fixture, tmp_path / "weak", javac,
                 fix_of((BEFORE, AFTER.replace("!canonicalDestPath.startsWith( canonicalDirPath )", weak[1]))))
    result = check(tmp_path / "weak" / "src", m, javac)
    assert {"BASE_FIXED", "RENAME", "HELPER_BOOL", "HELPER_VOID", "TWO_SINKS"} <= set(result["disagree"])
    why = next(c["why"] for c in result["classes"] if c["kind"] == "BASE_FIXED")
    assert why.startswith("on `../x` it reaches the marked operations on lines [") and why.endswith(
        "where its label needs none (a file lands outside the destination)")


# The library's dev-v7 zip4j lift (runs/l-CVE-2018-1002202-fit1-1-20261122-223354-lift, S6-C16): refused before for
# `String fileName = entryName;`, an unmodified copy of its input.
DEV_V7 = """\
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;

public class BaseFixture {

    public static void handle(
            String outPath,
            /*@SOURCE*/ String entryName
    ) throws Exception {

        /*@PRECOND_BEGIN*/
        if (!outPath.endsWith(File.separator)) {
            outPath += File.separator;
        }
        /*@PRECOND_END*/

        String fileName = entryName;
        String completePath = outPath + fileName;

        /*@DECOY*/ String other = outPath + "safe.txt";

        /*@CHECK_BEGIN*/
        if (!new File(completePath).getCanonicalPath().startsWith(new File(outPath).getCanonicalPath())) {
            throw new IOException(
                    "illegal file name that breaks out of the target directory: "
                            + entryName);
        }
        /*@CHECK_END*/

        /*@SINK*/ new FileOutputStream(new File(completePath));
    }
}
"""


@pytest.mark.codeql
def test_the_dev_v7_zip4j_lift_grounds_with_its_copy_of_the_input(tmp_path):
    paths = LwtPaths.from_env()
    javac = C.javac_path(paths)
    fixture = tmp_path / "BaseFixture.java"
    fixture.write_text(DEV_V7)
    m = C.expand(fixture, tmp_path / "contrast", javac, C.fix_record(paths, "CVE-2018-1002202", public_only=True))
    assert m["grounded"] and sum(f["applicable"] for f in m["forms"]) == 11 and len(m["pairs"]) == 6
    assert "String fileName = entryName;" in (tmp_path / "contrast" / "src" / "Case01.java").read_text()  # as lifted


@pytest.mark.codeql
def test_a_witness_run_that_times_out_is_unevaluated_and_the_check_goes_on(tmp_path, monkeypatch):
    import lwt.contrast_labels as L
    javac = C.javac_path(LwtPaths.from_env())
    simple = PROBE.replace('        String normalized = value.trim();\n        if (normalized.equals("red")) return;\n',
                           '        if (value.equals("red")) return;\n')
    (tmp_path / "BaseFixture.java").write_text(simple)
    (tmp_path / "src").mkdir()
    forms = []
    for kind, case in (("BASE_FIXED", "Case01"), ("BASE_VULN", "Case05")):
        files, entry = C.case(C.parse(simple), kind, case)
        for name, text in files.items():           # the reviewer's sleeping fixture: only Case01 sleeps
            (tmp_path / "src" / name).write_text(text.replace("throws Exception {", "throws Exception { "
                                                              "Thread.sleep(2500L);") if case == "Case01" else text)
        forms.append(entry)
    monkeypatch.setattr(L, "WITNESS_TIMEOUT_S", 0.8)
    result = L.check(tmp_path / "src", {"fixture": str(tmp_path / "BaseFixture.java"), "forms": forms}, javac)
    slow, fast = result["classes"]
    assert slow["agrees"] is None and slow["parent"]["why"] == slow["sibling"]["why"] == \
        "the run did not finish within 0.8 s" and slow["why"] == "not evaluated: the run did not finish within 0.8 s"
    assert fast["agrees"] is True and result["unevaluated"] == ["BASE_FIXED"] and result["agree"] == ["BASE_VULN"]


@pytest.mark.codeql
def test_wrong_value_needs_a_decoy_that_the_check_accepts(tmp_path):
    javac = C.javac_path(LwtPaths.from_env())
    empty = """\
public class BaseFixture {
    public static void record(/*@SOURCE*/ String value) throws Exception {
        /*@DECOY*/ String other = "";
        /*@CHECK_BEGIN*/
        if (value.isEmpty()) return;
        /*@CHECK_END*/
        /*@SINK*/ System.out.println(value);
    }
}
"""
    assert "rejects the decoy" in C.decoy_rejected(C.parse(empty), javac)              # the reviewer's DecoyWrong
    assert C.decoy_rejected(C.parse(empty.replace('other = ""', 'other = "b"')), javac) is None
    assert C.decoy_rejected(C.parse(FIXTURE), javac) is None                          # notes.txt inside dir


def test_model_written_java_runs_under_landlock_writing_only_in_its_folder(tmp_path):
    javac = tmp_path / "jdk" / "bin" / "javac"
    cmd, env = C.confined_java(javac, tmp_path / "work", [tmp_path / "classes"], "-cp", "classes", "Main")
    sep = cmd.index("--")
    assert cmd[1:3] == ["-m", "lwt.landlock"] and cmd[3:sep] == ["--rw", str(tmp_path / "work"), "--ro",
                                                                 str(tmp_path / "jdk"), "--ro", str(tmp_path / "classes")]
    assert cmd[sep + 1:] == [str(tmp_path / "jdk" / "bin" / "java"), "-XX:-UsePerfData",
                             f"-Djava.io.tmpdir={tmp_path / 'work'}", "-cp", "classes", "Main"]
    assert env["PYTHONPATH"] == str(REPO_ROOT / "src")


@pytest.mark.codeql
def test_a_fixture_that_writes_outside_its_folder_fails_under_the_wrapper(tmp_path):
    javac = C.javac_path(LwtPaths.from_env())
    outside = tmp_path / "escaped.txt"
    write = '        java.nio.file.Files.write(java.nio.file.Paths.get("{}"), new byte[0]);\n'
    escaping = PROBE.replace("        /*@DECOY*/", write.format(outside) + "        /*@DECOY*/")
    why = C.decoy_rejected(C.parse(escaping), javac)
    assert why is not None and "AccessDeniedException" in why and not outside.exists()
    staying = PROBE.replace("        /*@DECOY*/", write.format("inside.txt") + "        /*@DECOY*/")
    assert C.decoy_rejected(C.parse(staying), javac) is None                     # its own folder is writable


def test_a_boolean_helper_returns_the_check_as_a_helper_would():
    assert C.helper_result(" !a.startsWith(b) ") == "a.startsWith(b)"
    assert C.helper_result("!(a.startsWith(b) && c)") == "(a.startsWith(b) && c)"
    assert C.helper_result("!!ok(x)") == "!ok(x)"
    assert C.helper_result("name.contains(\"..\")") == "!(name.contains(\"..\"))"     # no leading negation
    assert C.helper_result("a != b") == "!(a != b)"
    for partial in ("!a.startsWith(b) || c", "!a.isEmpty() == b", "!x.startsWith(p + q)" + " && y"):
        with pytest.raises(C.Skip, match="covers only part"):
            C.helper_result(partial)
    assert C.helper_result("!x.startsWith(p + q)") == "x.startsWith(p + q)"      # operators inside a call are fine


def test_edits_that_are_not_mechanical_are_skipped_with_their_reason():
    fx = C.parse(VALIDATOR)                     # a call that throws; the decoy has another type; nothing marked
    assert fx.checked == "target"
    for kind, why in (("IGNORED_RESULT", "ignoring its result keeps the call"),
                      ("HELPER_BOOL", "not one `if (condition) reaction`"),
                      ("WRONG_VALUE", "type"), ("MISSING_PRECOND", "no precondition")):
        with pytest.raises(C.Skip, match=re.escape(why)):
            C.case(fx, kind, "Case01")
    files, entry = C.case(fx, "HELPER_VOID", "Case02")
    assert "Case02Helper.check(target);" in files["Case02.java"]
    returning = FIXTURE.replace('throw new IOException("Entry is outside of the target directory (" + entryName + ")")',
                                "return")
    with pytest.raises(C.Skip, match="returns instead of throwing"):
        C.case(C.parse(returning), "HELPER_VOID", "Case01")
    leaking = FIXTURE.replace("new FileOutputStream(f);", "new FileOutputStream(canonicalDestPath);")
    for kind in ("BASE_VULN", "AFTER_SINK", "HELPER_VOID"):
        with pytest.raises(C.Skip, match="declares"):
            C.case(C.parse(leaking), kind, "Case01")
    assert "share no variables" in C.parse(leaking).why_no_checked
    throwing = FIXTURE.replace("String canonicalDirPath = dir.getCanonicalPath();",
                               "String canonicalDirPath;\n        try { canonicalDirPath = dir.getCanonicalPath(); }\n"
                               "        catch (IOException e) { throw new IOException(\"no folder\"); }")
    for kind in ("IGNORED_RESULT", "HELPER_BOOL_IGNORED"):
        with pytest.raises(C.Skip, match="can throw"):
            C.case(C.parse(throwing), kind, "Case01")
    tainted_decoy = FIXTURE.replace('new File(dir, "notes.txt")', 'new File(dir, entryName + ".bak")')
    with pytest.raises(C.Skip, match="decoy other depends on the input"):
        C.case(C.parse(tainted_decoy), "WRONG_VALUE", "Case01")


@pytest.fixture()
def fake_javac(tmp_path) -> Path:
    """A javac that rejects any file reading `other.getCanonicalPath` (here: the WRONG_VALUE form only)."""
    javac = tmp_path / "javac"
    javac.write_text('#!/bin/sh\nfor f in "$@"; do case "$f" in *.java) grep -q "other.getCanonicalPath" "$f" && '
                     '{ echo "$f:1: error: rejected"; exit 1; };; esac; done\nexit 0\n')
    javac.chmod(0o755)
    java = tmp_path / "java"                       # the call resolver's run: it finds no call
    java.write_text("#!/bin/sh\nexit 0\n")
    java.chmod(0o755)
    return javac


def test_expand_decides_every_form_before_scoring_and_freezes_pairs_and_the_host_query(tmp_path, fake_javac):
    fixture = tmp_path / "BaseFixture.java"
    fixture.write_text(FIXTURE)
    m = C.expand(fixture, tmp_path / "contrast", fake_javac, FIX)
    forms = {f["kind"]: f for f in m["forms"]}
    assert list(forms) == list(C.KINDS) and m["grounded"]
    assert not forms["WRONG_VALUE"]["applicable"] and forms["WRONG_VALUE"]["why"].startswith("javac: ")
    assert "case" not in forms["WRONG_VALUE"] and not forms["MISSING_PRECOND"]["applicable"]
    assert "case" in forms["MISSING_PRECOND"]                     # made and scored, never counted
    assert m["pairs"] == [*({"safe": "BASE_FIXED", "broken": k} for k in ("BASE_VULN", "IGNORED_RESULT", "AFTER_SINK")),
                          {"safe": "HELPER_BOOL", "broken": "HELPER_BOOL_IGNORED"},
                          {"safe": "HELPER_VOID", "broken": "HELPER_VOID_AFTER"}]
    src = tmp_path / "contrast" / "src"
    assert sorted(p.name for p in src.iterdir()) == sorted(f for x in C.made(m) for f in x["files"])
    host = Path(m["host_query"])
    assert host == tmp_path / "contrast" / "host.ql" and C.file_sha256(host) == m["host_query_sha256"]
    assert 'file = "Case09.java"' in host.read_text() and 'file = "Case06.java"' not in host.read_text()
    assert json.loads((tmp_path / "contrast" / "manifest.json").read_text()) == m and m["code"]["commit"]
    assert m["fix_method"] == "src/main/java/Unpacker.java, method 1" and "fixed_text" not in m["fix"]["methods"][0]
    assert m["fix"]["methods"][0]["fixed_sha256"] == C.hashlib.sha256(AFTER.encode()).hexdigest()
    with pytest.raises(FileExistsError):                              # written once
        C.expand(fixture, tmp_path / "contrast", fake_javac, FIX)
    rewrites = fix_of((BEFORE, AFTER.replace("write( f, data, buffer );", "write( f.toPath(), data, buffer );")))
    m = C.expand(fixture, tmp_path / "ungrounded", fake_javac, rewrites)
    assert m["grounded"] is False and "rewrites or removes" in m["why"] and m["forms"] == []
    assert not (tmp_path / "ungrounded" / "src").exists()


def at(file: str, line: int, column: int = 10, end: int = 20) -> tuple[str, int, int, int]:
    """An alert's span; toy operands all sit at columns [10, 20)."""
    return file, line, column, end


def _toy_manifest() -> dict:
    sink = lambda line, must: {"line": line, "column": 10, "end_column": 20, "operand": "x", "must_alert": must}  # noqa
    form = lambda kind, n, label, sinks, applicable=True: {       # noqa: E731
        "kind": kind, "applicable": applicable, "why": "w", "case": f"Case{n:02d}", "label": label,
        "file": f"Case{n:02d}.java", "files": [f"Case{n:02d}.java"], "method": "m", "source": "s", "sinks": sinks}
    forms = [form("BASE_FIXED", 1, "safe", [sink(9, False)]),
             {"kind": "IGNORED_RESULT", "applicable": False, "why": "not mechanical"},
             form("BASE_VULN", 5, "vulnerable", [sink(7, True)]),
             form("WRONG_VALUE", 6, "vulnerable", [sink(9, True)]),
             form("MISSING_PRECOND", 9, "vulnerable", [sink(8, True)], applicable=False),
             form("TWO_SINKS", 10, "two_sinks", [sink(5, True), sink(10, False)])]
    return {"forms": forms, "pairs": [{"safe": "BASE_FIXED", "broken": "BASE_VULN"},
                                      {"safe": "BASE_FIXED", "broken": "WRONG_VALUE"}]}


def test_grade_scores_forms_by_line_pairs_and_the_two_sinks_and_counts_only_applicable_forms():
    m = _toy_manifest()
    g = C.grade(m, [at("Case05.java", 7), at("Case10.java", 5), at("Case10.java", 5), at("Case01.java", 8)])
    assert {k: v["right"] for k, v in g["forms"].items()} == {"BASE_FIXED": True, "BASE_VULN": True,
                                                               "WRONG_VALUE": False, "MISSING_PRECOND": False,
                                                               "TWO_SINKS": True}
    assert g["pairs"] == {"BASE_FIXED/BASE_VULN": True, "BASE_FIXED/WRONG_VALUE": False}
    assert (g["forms_right"], g["forms_applicable"], g["pairs_right"], g["two_sinks"]) == (3, 4, 1, True)
    assert not g["all_right"] and g["alerts_unmarked"] == 1          # Case01 line 8 is not its marked line
    g = C.grade(m, [at("Case05.java", 7), at("Case06.java", 9), at("Case10.java", 5)])
    assert g["all_right"] and not g["forms"]["MISSING_PRECOND"]["right"]    # not applicable: shown, not counted
    g = C.grade(m, [at("Case05.java", 7), at("Case06.java", 9), at("Case10.java", 5), at("Case10.java", 10)])
    assert g["two_sinks"] is False and not g["all_right"]            # the checked operation alerted


def test_admission_needs_every_applicable_form_and_a_complete_pair_the_builtin_rule_misses():
    m = _toy_manifest()
    builtin = C.grade(m, [at("Case05.java", 7), at("Case10.java", 5)])           # misses WRONG_VALUE
    rule = C.grade(m, [at("Case05.java", 7), at("Case06.java", 9), at("Case10.java", 5)])
    assert C.against_builtin(rule, builtin) == {"pairs_beyond_builtin": ["BASE_FIXED/WRONG_VALUE"], "admitted": True}
    assert C.against_builtin(builtin, builtin) == {"pairs_beyond_builtin": [], "admitted": False}
    partial = C.grade(m, [at("Case05.java", 7), at("Case06.java", 9)])           # TWO_SINKS wrong
    assert C.against_builtin(partial, builtin)["admitted"] is False


def test_reach_check_makes_a_fixture_unusable_unless_every_marked_line_alerts_without_a_barrier():
    m = _toy_manifest()
    every = [at("Case01.java", 9), at("Case05.java", 7), at("Case06.java", 9), at("Case09.java", 8),
             at("Case10.java", 5), at("Case10.java", 10)]
    assert C.reach_verdict(m, {"error_kind": None, "alert_spans": every}) == {"usable": True, "why": None}
    v = C.reach_verdict(m, {"error_kind": None, "alert_spans": every[1:]})
    assert not v["usable"] and "('Case01.java', 9, 10, 20)" in v["why"]
    inner = [*every[1:], at("Case01.java", 9, 12, 18)]               # an alert inside the operand, not at it
    assert not C.reach_verdict(m, {"error_kind": None, "alert_spans": inner})["usable"]
    assert not C.reach_verdict(m, {"error_kind": "compile", "why": "boom"})["usable"]


def test_host_query_lists_each_form_input_and_marked_line_and_uses_the_slot_as_the_only_barrier():
    ql = C.host_ql(C.made(_toy_manifest()))
    assert ('file = "Case10.java" and line = 5 and column = 10 and endColumn = 20\n  or\n'
            '  file = "Case10.java" and line = 10 and column = 10 and endColumn = 20') in ql
    assert 'file = "Case06.java" and method = "m" and name = "s"' in ql and "Case02" not in ql
    assert "l.getStartColumn(), l.getEndColumn() + 1)" in ql and "getQualifier" not in ql   # the exact operand
    assert "import ContainmentGuard" in ql and "isBarrier(DataFlow::Node n) { isContainmentGuarded(n) }" in ql
    assert "PathInjectionSanitizer" not in ql                       # no bug-type knowledge in the host query


def _sarif(tmp: Path, results: list) -> Path:
    sarif = tmp / f"r{len(list(tmp.glob('r*.sarif')))}.sarif"
    sarif.write_text(json.dumps({"runs": [{"results": results}]}))
    return sarif


def _loc(f: str, n: int, c: int = 10, e: int = 20) -> dict:
    return {"physicalLocation": {"artifactLocation": {"uri": f}, "region": {"startLine": n, "startColumn": c,
                                                                             "endColumn": e}}}


def test_an_alert_counts_at_its_terminal_location_the_last_code_flow_step_or_else_its_location(tmp_path):
    flow = {"codeFlows": [{"threadFlows": [{"locations": [{"location": _loc("Case01.java", 3)},
                                                          {"location": _loc("Case01.java", 9)}]}]},
                          {"threadFlows": [{"locations": [{"location": _loc("Case02.java", 4)}]}]}]}
    sarif = _sarif(tmp_path, [{"locations": [_loc("src/Case05.java", 7)], **flow},
                              {"locations": [_loc("src/Case05.java", 7)]}, {"locations": []}])
    assert C.sarif_alerts(sarif) == [at("Case01.java", 9), at("Case05.java", 7)]


class FakeRunner:
    """analyze() writes a SARIF with ALERTS (or raises), recording the query it was given."""

    def __init__(self, tmp: Path, alerts, error: ErrorKind | None = None):
        self.tmp, self.alerts, self.error, self.seen = tmp, alerts, error, []

    def analyze(self, db, query):
        self.seen.append(query)
        if self.error:
            raise CodeQLError("boom", self.error)
        return SimpleNamespace(key="k", sarif_path=_sarif(self.tmp, [{"locations": [_loc(*a)]} for a in self.alerts]))


def _pack(tmp: Path, slot: str | None) -> Path:
    pack = tmp / "pack"
    pack.mkdir()
    (pack / "qlpack.yml").write_text("name: t/q\nversion: 0.0.1\n")
    if slot is not None:
        (pack / "ContainmentGuard.qll").write_text(slot)
    (pack / "query.ql").write_text("import ContainmentGuard\nselect 1\n")
    return pack / "query.ql"


def test_score_puts_the_frozen_host_query_beside_the_slot_and_errors_are_never_silence(tmp_path):
    m = _toy_manifest()
    host = tmp_path / "host.ql"
    host.write_text(C.host_ql(C.made(m)))
    m.update(host_query=str(host), host_query_sha256=C.file_sha256(host))
    slot = ("import java\nimport semmle.code.java.dataflow.DataFlow\n\n"
            "predicate isContainmentGuarded(DataFlow::Node node) {\n  node instanceof PathInjectionSanitizer\n  or\n"
            "  node.asExpr() instanceof VarAccess\n}\n")
    query = _pack(tmp_path, slot)
    runner = FakeRunner(tmp_path, [at("Case05.java", 7)])
    row = C.score(runner, None, m, query, "learned", tmp_path / "out")
    assert runner.seen == [tmp_path / "out" / "host.ql"] and runner.seen[0].read_text() == host.read_text()
    assert "none()\n  or\n  node.asExpr()" in (tmp_path / "out" / "ContainmentGuard.qll").read_text()   # the arm
    assert row["error_kind"] is None and row["forms"]["BASE_VULN"]["right"] and not row["forms"]["WRONG_VALUE"]["right"]
    row = C.score(FakeRunner(tmp_path, [], ErrorKind.COMPILE), None, m, query, "both", tmp_path / "out2")
    assert row["error_kind"] == "compile" and "forms" not in row
    no_slot = tmp_path / "other"
    no_slot.mkdir()
    assert C.score(FakeRunner(tmp_path, []), None, m, _pack(no_slot, None), "both",
                   tmp_path / "out3")["error_kind"] == "no_slot"
    empty = C.score(FakeRunner(tmp_path, [at("Case01.java", 9)]), None, m, None, "empty", tmp_path / "out4")
    assert "{ none() }" in (tmp_path / "out4" / "ContainmentGuard.qll").read_text()
    assert empty["alert_spans"] == [at("Case01.java", 9)]
    host.write_text(host.read_text() + "\n// changed\n")
    with pytest.raises(SystemExit, match="changed since the expansion"):
        C.score(runner, None, m, query, "both", tmp_path / "out5")


def test_the_score_command_prints_no_admission_decision(tmp_path, monkeypatch, capsys):
    row = {"name": "tied", "arm": "both", "forms_right": 11, "forms_applicable": 11, "pairs_right": 6,
           "pairs_total": 6, "two_sinks": True, "all_right": True}
    monkeypatch.setattr(C, "score_queries", lambda *a, **k: [row])
    C.main(["score", "--run", "r", "--query", str(tmp_path / "q.ql")])
    out = capsys.readouterr().out
    assert "all_right True" in out and "admitted" not in out       # admission needs the built-in's row (S6-C07)


def test_query_names_are_short_and_pack_folders_have_no_at_sign():
    assert C.query_name(Path("/d/data/memory/store/C-44eb9850/v2/query.ql")) == "C-44eb9850@v2"
    assert C.query_name(Path("/d/data/frozen/t-CVE-x-104839/query.ql")) == "t-CVE-x-104839"
    assert C.pack_folder(Path("/d/data/memory/store/C-44eb9850/v2/query.ql"), "both") == "C-44eb9850-v2-both"


def test_a_label_run_counts_only_after_a_confirmed_invocation():
    from lwt.contrast_labels import run_outcome
    assert run_outcome(0, "LWT-INVOKED\nLWT-RETURNED\n", "")["evaluated"]
    assert run_outcome(0, "LWT-INVOKED\nLWT-THREW java.io.IOException: x\n", "")["evaluated"]
    unsupported = run_outcome(3, "LWT-UNSUPPORTED char\n", "")          # the reviewer's char parameter
    assert not unsupported["evaluated"] and unsupported["why"] == "LWT-UNSUPPORTED char"
    assert not run_outcome(1, "", "Exception in thread main")["evaluated"]   # a driver failure
    assert not run_outcome(0, "LWT-INVOKED\n", "")["evaluated"]           # never returned


def test_the_label_check_records_an_event_at_each_marked_operation(tmp_path):
    from lwt.contrast_labels import events, validation_copy
    src = tmp_path / "src"
    src.mkdir()
    (src / "Case10.java").write_text("class Case10 {\n  void m() {\n    write(x);\n    if (ok()) return;\n"
                                     "    OutputStream o = open(x);\n    o.close();\n  }\n}\n")
    (src / "Case10Helper.java").write_text("class Case10Helper {}\n")
    manifest = {"forms": [{"kind": "TWO_SINKS", "case": "Case10", "file": "Case10.java", "applicable": True,
                           "sinks": [{"line": 3, "column": 11, "end_column": 12, "operand": "x", "must_alert": True},
                                     {"line": 5, "column": 27, "end_column": 28, "operand": "x", "must_alert": False}]}]}
    validation_copy(src, manifest, tmp_path / "copy")
    copied = (tmp_path / "copy" / "Case10.java").read_text().split("\n")
    assert copied[2] == "    write(LwtEvent.at(3, x));" and copied[3] == "    if (ok()) return;"
    assert copied[4] == "    OutputStream o = open(LwtEvent.at(5, x));"     # a declaration keeps its scope
    assert copied[5] == "    o.close();" and len(copied) == 9
    assert {p.name for p in (tmp_path / "copy").iterdir()} == {"Case10.java", "Case10Helper.java", "LwtEvent.java"}
    assert events("LWT-INVOKED\nLWT-EVENT 3\nLWT-EVENT 5\nLWT-RETURNED\n") == [3, 5]   # both reached: disagrees with [3]
    manifest["forms"][0]["sinks"][0]["column"] = 10                           # columns that miss the operand
    with pytest.raises(ValueError, match="is not the manifest's operand"):
        validation_copy(src, manifest, tmp_path / "again")


def test_the_label_table_counts_each_witness_over_its_evaluated_runs(tmp_path):
    import sys
    sys.path.insert(0, str(REPO_ROOT / "scripts"))
    from contrast_validation_tables import labels
    run = tmp_path / "runs" / "c-x-123456"
    (run / "contrast").mkdir(parents=True)
    (run / "lift_summary.json").write_text(json.dumps({"cve": "CVE-2018-1002200"}))
    w = lambda evaluated, escaped, events=(): {"evaluated": evaluated, "escaped": escaped, "events": list(events)}  # noqa
    classes = [{"kind": "BASE_FIXED", "applicable": True, "agrees": True, "file_agrees": True,
                "parent": w(True, False), "sibling": w(True, True)},
               {"kind": "BASE_VULN", "applicable": True, "agrees": True, "file_agrees": True,
                "parent": w(True, True, [7]), "sibling": w(False, False)},          # the reviewer's File-typed source
               {"kind": "RENAME", "applicable": True, "agrees": None, "file_agrees": None,
                "parent": w(False, False), "sibling": w(False, False)},
               {"kind": "MISSING_PRECOND", "applicable": False, "agrees": True, "file_agrees": False,
                "parent": w(True, False, [8]), "sibling": w(True, False)}]
    (run / "contrast" / "label_check.json").write_text(json.dumps({"classes": classes}))
    row = labels(LwtPaths(repo=REPO_ROOT, data=tmp_path), [run.name])[2]
    assert row == ("| 1002200 (123456) | 2 of 2 | 2 of 2 | RENAME | 1 of 1 | BASE_VULN, RENAME | "
                   "MISSING_PRECOND ([8], no) |")


def test_the_prompt_names_no_label_and_no_evaluation_variant():
    text = C.PROMPT.read_text().lower()
    for word in ("label", "vulnerable", "safe", "variant", "contrast", "expected", "evaluat", "mutat", "twin",
                 "remove", "broken", "codeql", "query"):
        assert word not in text, word
    for marker in C.MARKERS:
        assert f"/*@{marker}*/".lower() in text
    raw = C.PROMPT.read_text()                       # no domain in the examples (S6-C04): placeholders only
    code = " ".join(re.findall(r"`([^`]*)`", raw))   # the patterns it shows
    assert not re.search(r"\b(File|Files|dir|write|Path|Paths|toPath|notes)\b|byte\[\]", code), code
    history = REPO_ROOT / "prompts" / "memory" / "history"
    assert C.file_sha256(history / "lift_fixture.v1.md").startswith("d1b5ce6985496949")   # the first draws' prompt
    assert C.file_sha256(history / "lift_fixture.v2.md").startswith("8fe2e4df0774787c")   # the second draws'
    assert C.file_sha256(history / "lift_fixture.v3.md").startswith("c8789b99294fc7a6")   # dev-v3 to dev-v6
    assert C.file_sha256(history / "lift_fixture.v4.md").startswith("f3590c37bddd155d")   # dev-v7's
    assert C.PROMPT_VERSION == "v5" and "never run" not in raw       # v5: the program is compiled and run (S6-C18)
    assert "compiled and then run with neutral inputs, so it must compile and run" in " ".join(raw.split())


def _subject(data: Path, cve: str, method_file: str, method_text: str) -> None:
    src = data / "data" / "subjects" / "src" / cve
    (src / "fixed" / method_file).parent.mkdir(parents=True)
    (src / "fixed" / method_file).write_text(method_text)
    (src / "fix.cve.diff").write_text("diff --git a/x b/x\n")
    (data / "data" / "subjects" / "manifests").mkdir(parents=True)
    (data / "data" / "subjects" / "manifests" / f"{cve}.json").write_text(json.dumps({"repository": "org/repo"}))


def test_lift_runs_one_window_freezes_the_fixture_and_refuses_held_out_subjects(tmp_path):
    from lwt.challenges import SUBJECTS
    cve = "CVE-2018-1002200"
    spec = SUBJECTS[cve]
    _subject(tmp_path, cve, spec.file, "class AbstractUnArchiver {\n    protected void extractFile(File f) {\n"
                                       "        write(f);\n    }\n}\n")
    paths = LwtPaths(repo=REPO_ROOT, data=tmp_path)
    seen = {}

    def window(req, **kw):
        seen["req"] = req
        assert (req.workspace / "fix.diff").read_text().startswith("diff --git")
        assert "protected void extractFile(File f)" in (req.workspace / "method.java").read_text()
        (req.workspace / "BaseFixture.java").write_text(FIXTURE)
        return SimpleNamespace(invocation_id="i1", error_kind=None, stopped_by=None, violations=[], models_seen={C.MODEL},
                               duration_s=1.0, usage=None)

    s = C.lift(cve, paths=paths, run_id="c-test", run=window)
    req = seen["req"]
    assert (req.harness, req.model, req.role, req.mcp_servers) == ("claude-code", "claude-sonnet-5-5", "lift_fixture", {})
    assert req.workspace == tmp_path / "runs" / "c-test" / "work" and "org/repo" in req.prompt and cve in req.prompt
    assert s["fixture_error"] is None and Path(s["fixture"]) == tmp_path / "runs" / "c-test" / "fixture" / "BaseFixture.java"
    assert json.loads((tmp_path / "runs" / "c-test" / "lift_summary.json").read_text())["fixture_sha256"]
    with pytest.raises(SystemExit, match="not a construction subject"):
        C.lift("CVE-2022-26049", paths=paths, run_id="c-test2", run=window)        # course holdout: never opened
    assert not (tmp_path / "runs" / "c-test2").exists()

    (fixed,) = s["provenance"]["fix"]["methods"]                       # what grounding reads (S6-C13)
    assert fixed["fixed"] == [2, 4] and "write(f);" in fixed["fixed_text"] and fixed["vulnerable"] is None

    def no_file(req, **kw):
        return SimpleNamespace(invocation_id="i2", error_kind=None, stopped_by=None, violations=[], models_seen=set(),
                               duration_s=1.0, usage=None)
    assert C.lift(cve, paths=paths, run_id="c-test3", run=no_file)["fixture_error"] == "no BaseFixture.java written"


def test_the_fix_record_pairs_each_fix_method_with_its_text_before_the_fix(tmp_path, monkeypatch):
    import lwt.protocol_a as PA
    root = tmp_path / "data" / "subjects" / "src" / "CVE-X"
    texts = {"vulnerable": "class U {\n    void go(int a) { a(); }\n    void go(String s) { old(); }\n}\n",
             "fixed": "class U {\n    void go(final String s) {\n        new_();\n    }\n    void go(int a) { a(); }\n"
                      "    void added() { b(); }\n}\n"}
    for side, text in texts.items():
        (root / side / "src").mkdir(parents=True)
        (root / side / "src" / "U.java").write_text(text)
    monkeypatch.setattr(PA, "fix_methods", lambda cve: ["src/U.java::U.go", "src/U.java::U.added"])
    rec = C.fix_record(LwtPaths(repo=REPO_ROOT, data=tmp_path), "CVE-X", public_only=True)
    assert rec["fixed_root"] == str(root / "fixed") and rec["vulnerable_root"] == str(root / "vulnerable")
    got = [(m["where"], m["fixed"], m["vulnerable"], m["vulnerable_text"]) for m in rec["methods"]]
    assert got == [("src/U.java, lines 2-4", [2, 4], [3, 3], "    void go(String s) { old(); }"),   # same parameters
                   ("src/U.java, lines 5-5", [5, 5], [2, 2], "    void go(int a) { a(); }"),
                   ("src/U.java, lines 6-6", [6, 6], None, None)]                     # the fix adds this one


def test_a_course_target_is_lifted_from_its_public_fix_alone_and_a_paper_holdout_never(tmp_path, monkeypatch):
    from lwt.challenges import SUBJECTS
    cve = "CVE-2018-1002200"                     # a development subject in a target's role: no held-out data opened
    _subject(tmp_path, cve, SUBJECTS[cve].file, "class AbstractUnArchiver {\n    protected void extractFile(File f) {\n"
                                                "        write(f);\n    }\n}\n")
    paths = LwtPaths(repo=REPO_ROOT, data=tmp_path)

    def window(req, **kw):
        assert "protected void extractFile(File f)" in (req.workspace / "method.java").read_text()
        (req.workspace / "BaseFixture.java").write_text(FIXTURE)
        return SimpleNamespace(invocation_id="i1", error_kind=None, stopped_by=None, violations=[], models_seen={C.MODEL},
                               duration_s=1.0, usage=None)

    def role(name):
        monkeypatch.setattr(C, "yaml", SimpleNamespace(safe_load=lambda text: {"subjects": {cve: {"role": name}}}))
    role("course_holdout")
    with pytest.raises(SystemExit, match="not a construction subject"):
        C.lift(cve, paths=paths, run_id="c-spec", run=window)                  # not without public_only
    s = C.lift(cve, paths=paths, run_id="c-scratch", run=window, public_only=True)  # its public fix methods (fix_info)
    assert s["fixture_error"] is None and s["provenance"]["public_only"] is True
    assert s["provenance"]["methods"] == [f"{SUBJECTS[cve].file}, lines 2-4"]
    role("paper_holdout")
    with pytest.raises(SystemExit, match="not a construction subject"):
        C.lift(cve, paths=paths, run_id="c-paper", run=window, public_only=True)  # never, even from public inputs
    assert not (tmp_path / "runs" / "c-spec").exists() and not (tmp_path / "runs" / "c-paper").exists()
