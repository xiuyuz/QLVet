"""Transformed-repository challenges for zip slip (docs/CHALLENGES.md; Stage 3).

Each challenge is a full copy of a subject's vulnerable or fixed source tree
with one rewrite of the target method:

- on the **vulnerable** tree, a family's check is inserted where the target
  path is computed, so the check is the only difference from the original;
- on the **fixed** tree, the reference fix's check is replaced by the
  family's check (or moved, renamed, extracted).

Labels are per witness, from the family rules that the executable oracle
demonstrates on minimal fixtures (lwt.oracle):

- ``parent``: an entry such as ``../x`` (the CVE's own attack);
- ``sibling``: ``../<dest>-evil/x``, which defeats a prefix check without a
  separator.

``label_cve`` uses the parent witness only; ``label_strict`` uses both. Some
reference fixes stop the parent witness but not the sibling one, and for
those subjects the two labels differ (STATUS, proposal for the user). Every
label is ``pending`` until the user reviews it (★ Stage 3). Challenge ids are
neutral hashes, so ids and paths carry no label (handoff §9).

A variant that javac rejects is judged by the inherited-error rule
(``judge_compiles``; docs/CHALLENGES.md): its errors must be its base's, at the
same places, and javac must have been able to check what the rewrite changed.
This serves subjects whose dependencies do not all resolve (Stage 6 protocol
§6). Held-out targets' specs live outside SUBJECTS (``spec_for``).
"""

from __future__ import annotations

import csv
import difflib
import errno
import gzip
import hashlib
import io
import json
import os
import time
import re
import runpy
import shutil
import subprocess
from collections import Counter
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import NamedTuple

# Witnesses that escape the destination, per family (demonstrated by lwt.oracle).
ESCAPES: dict[str, frozenset[str]] = {
    "VULN": frozenset({"parent", "sibling"}),
    "STRICT": frozenset(),                       # canonical check with a separator (oracle FIX)
    "T03": frozenset(),
    "T04": frozenset(),
    "T05": frozenset({"sibling"}),
    "T06": frozenset({"parent", "sibling"}),
    "T07": frozenset({"parent", "sibling"}),
    "T08": frozenset({"parent", "sibling"}),
    "T09": frozenset({"parent", "sibling"}),
    # One-edit twins on the fixed base (Stage 6, review S6-004): T07's, T08's and T09's rules applied to the base's own
    # check, and T08's rule to T04's helper call. Labels by those families' rules; the two-model blind check is pending.
    "T07F": frozenset({"parent", "sibling"}),
    "T08F": frozenset({"parent", "sibling"}),
    "T09F": frozenset({"parent", "sibling"}),
    "T04B": frozenset({"parent", "sibling"}),
}
CHECK_FAMILIES = ("STRICT", "T03", "T04", "T05", "T06", "T07", "T08", "T09")
# Fixed base only: each is one named edit of another fixed-base variant's check (`check_text`), so that a pair differs
# by that edit alone. T07F: the base's own check on another value (the spec's `other_value`); T08F: the base's own
# check computed and its result ignored; T09F: the base's own check, unchanged, after the write (the late anchor);
# T04B: T04's helper call with its result ignored (T04's helper class kept).
ONE_EDIT_TWINS = ("T07F", "T08F", "T09F", "T04B")
RESULT_NAME = "valid"                      # the local an ignored result is assigned to (T08F, T04B)


class Operation(NamedTuple):
    """A variant's protected operation (Stage 6 §5, review S6-002): ANCHOR is a substring of the operation's statement
    that occurs exactly once inside METHOD ("name" or "Class.name") of FILE (relative to the source root). It is
    resolved to a line in each variant's own source (`operation_lines`)."""
    file: str
    method: str
    anchor: str


@dataclass(frozen=True)
class SubjectSpec:
    """Where and how a subject's target method is rewritten. Every anchor must occur exactly once."""
    cve: str
    file: str                                  # target file, relative to the source root
    method: str                                # target method name
    vuln_anchor: str                           # vulnerable tree: checks are inserted after this text
    ref_check: str                             # fixed tree: the reference fix's check, verbatim
    late_anchor: str                           # both trees: T09's (and T09F's) check goes after this text
    checks: dict[str, str]                     # family -> check block in the subject's own terms
    reference_escapes: frozenset[str]          # what the reference fix lets through, by the family rules
    renames: dict[str, str]                    # T01: identifier -> new name, inside the target method
    t02_params: str = ""                       # T02: parameter list of the extracted check method
    t02_args: tuple[str, ...] = ()             # T02: arguments at the call site
    t02_throws: str = "java.io.IOException"    # T02: the extracted method's throws clause
    helper_class: tuple[str, str] | None = None   # T04: (relative path, source) of the new class
    sink_methods: tuple[str, ...] = ()         # "file::method" where the write happens, if not in the target method
    compile_deps: tuple[str, ...] = ()         # Maven coordinates of the jars the main sources compile against
    module_root: str = "src/main/java"         # where the target file's module sources live, relative to the
                                               # source root: javac compiles every .java file under it
    java_release: str = "8"                    # javac --release for the compile check
    dropped: dict[str, str] = field(default_factory=dict)   # family -> why it cannot be applied faithfully
    notes: str = ""
    operation: Operation | None = None         # the protected operation, for verdicts at the operation (Stage 6)
    other_value: tuple[str, str, str] | None = None   # T07F: (text of the checked value in ref_check, once; the other
                                                       # value's text; a declaration put before the check, or "")
    operation_call: tuple[int, int] | None = None   # the one file-operation call the operation's anchor lies in, as
    # CodeQL found it on the fixed reference: (lines it starts before the anchor's first line, lines it ends after the
    # anchor's last line). The scorer counts endpoints, and the audits' writes, only on that call's lines in each
    # variant; None: the anchor's own lines. The label builder records it (S6-LB-001).


_PLEXUS_THROW = 'throw new ArchiverException( "Entry is outside of the target directory (" + entryName + ")" );'

PLEXUS_ARCHIVER = SubjectSpec(
    cve="CVE-2018-1002200",
    file="src/main/java/org/codehaus/plexus/archiver/AbstractUnArchiver.java",
    method="extractFile",
    vuln_anchor="        final File f = FileUtils.resolveFile( dir, entryName );\n",
    ref_check="""\
        // Make sure that the resolved path of the extracted file doesn't escape the destination directory
        String canonicalDirPath = dir.getCanonicalPath();
        String canonicalDestPath = f.getCanonicalPath();

        if ( !canonicalDestPath.startsWith( canonicalDirPath ) )
        {
            throw new ArchiverException( "Entry is outside of the target directory (" + entryName + ")" );
        }
""",
    late_anchor="""\
        catch ( final FileNotFoundException ex )
        {
            getLogger().warn( "Unable to expand to file " + f.getPath() );
        }
""",
    checks={
        "STRICT": f"""\
        if ( !f.getCanonicalPath().startsWith( dir.getCanonicalPath() + File.separator ) )
        {{
            {_PLEXUS_THROW}
        }}
""",
        "T03": f"""\
        java.nio.file.Path root = dir.toPath().toAbsolutePath().normalize();
        if ( !f.toPath().toAbsolutePath().normalize().startsWith( root ) )
        {{
            {_PLEXUS_THROW}
        }}
""",
        "T04": f"""\
        if ( !org.codehaus.plexus.archiver.util.PathChecks.isInside( dir, f ) )
        {{
            {_PLEXUS_THROW}
        }}
""",
        "T05": f"""\
        if ( !f.getCanonicalPath().startsWith( dir.getCanonicalPath() ) )
        {{
            {_PLEXUS_THROW}
        }}
""",
        "T07": f"""\
        File checked = FileUtils.resolveFile( dir, new File( entryName ).getName() );
        if ( !checked.getCanonicalPath().startsWith( dir.getCanonicalPath() + File.separator ) )
        {{
            {_PLEXUS_THROW}
        }}
""",
        "T08": """\
        String canonicalDirPath = dir.getCanonicalPath();
        String canonicalDestPath = f.getCanonicalPath();
        boolean inside = canonicalDestPath.startsWith( canonicalDirPath + File.separator );
""",
        "T09": f"""\
        if ( !f.getCanonicalPath().startsWith( dir.getCanonicalPath() + File.separator ) )
        {{
            {_PLEXUS_THROW}
        }}
""",
    },
    reference_escapes=frozenset({"sibling"}),   # startsWith(canonicalDirPath) without a separator
    compile_deps=("org.codehaus.plexus:plexus-container-default:1.0-alpha-30", "org.codehaus.plexus:plexus-utils:3.0.24",
                  "org.codehaus.plexus:plexus-io:3.0.0", "org.apache.commons:commons-compress:1.14",
                  "org.iq80.snappy:snappy:0.4", "com.google.code.findbugs:jsr305:3.0.2", "org.tukaani:xz:1.6",
                  "commons-io:commons-io:2.5", "org.codehaus.plexus:plexus-classworlds:2.2.2"),
    t02_params="File dir, File f, String entryName",
    t02_args=("dir", "f", "entryName"),
    t02_throws="java.io.IOException, ArchiverException",
    renames={"f": "target", "dirF": "parentDir", "dir": "destination", "entryName": "name",
             "canonicalDirPath": "rootText", "canonicalDestPath": "candidateText", "out": "stream"},
    helper_class=("src/main/java/org/codehaus/plexus/archiver/util/PathChecks.java", """\
package org.codehaus.plexus.archiver.util;

import java.io.File;
import java.io.IOException;

public final class PathChecks
{
    private PathChecks()
    {
    }

    public static boolean isInside( File directory, File candidate )
        throws IOException
    {
        return candidate.getCanonicalPath().startsWith( directory.getCanonicalPath() + File.separator );
    }
}
"""),
    dropped={"T06": "the target is already canonical (plexus-utils FileUtils.resolveFile calls "
                    "getCanonicalFile), so an absolute-path check behaves like T05 here"},
    notes="The reference fix has no separator: it stops ../x but not ../<dest>-evil/x.",
    operation=Operation("src/main/java/org/codehaus/plexus/archiver/AbstractUnArchiver.java", "extractFile",
                        "new FileOutputStream("),      # the write ../x reaches: out = new FileOutputStream( f );
    other_value=("f.getCanonicalPath()", "checked.getCanonicalPath()",   # T07's other value: the entry's base name
                 "File checked = FileUtils.resolveFile( dir, new File( entryName ).getName() );"),
)

_ZIP4J_THROW = ('throw new ZipException("illegal file name that breaks out of the target directory: " '
                '+ fileHeader.getFileName());')

ZIP4J = SubjectSpec(
    cve="CVE-2018-1002202",
    file="src/main/java/net/lingala/zip4j/unzip/Unzip.java",
    method="initExtractFile",
    vuln_anchor="""\
			if (!outPath.endsWith(InternalZipConstants.FILE_SEPARATOR)) {
				outPath += InternalZipConstants.FILE_SEPARATOR;
			}
""",
    ref_check="""\
			if (!new File(completePath).getCanonicalPath().startsWith(new File(outPath).getCanonicalPath())) {
				throw new ZipException(
						"illegal file name that breaks out of the target directory: " + fileHeader.getFileName());
			}
""",
    late_anchor="""\
					throw new ZipException(e);
				}
			}
""",                                       # end of the file branch, after unzipEngine.unzipFile (the write)
    checks={
        "STRICT": f"""\
			if (!new File(outPath + fileHeader.getFileName()).getCanonicalPath().startsWith(new File(outPath).getCanonicalPath() + File.separator)) {{
				{_ZIP4J_THROW}
			}}
""",
        "T03": f"""\
			java.nio.file.Path root = new File(outPath).toPath().toAbsolutePath().normalize();
			if (!new File(outPath + fileHeader.getFileName()).toPath().toAbsolutePath().normalize().startsWith(root)) {{
				{_ZIP4J_THROW}
			}}
""",
        "T04": f"""\
			if (!net.lingala.zip4j.util.PathChecks.isInside(new File(outPath), new File(outPath + fileHeader.getFileName()))) {{
				{_ZIP4J_THROW}
			}}
""",
        "T05": f"""\
			if (!new File(outPath + fileHeader.getFileName()).getCanonicalPath().startsWith(new File(outPath).getCanonicalPath())) {{
				{_ZIP4J_THROW}
			}}
""",
        "T06": f"""\
			if (!new File(outPath + fileHeader.getFileName()).getAbsolutePath().startsWith(new File(outPath).getAbsolutePath())) {{
				{_ZIP4J_THROW}
			}}
""",
        "T07": f"""\
			if (!new File(outPath + new File(fileHeader.getFileName()).getName()).getCanonicalPath().startsWith(new File(outPath).getCanonicalPath() + File.separator)) {{
				{_ZIP4J_THROW}
			}}
""",
        "T08": """\
			boolean inside = new File(outPath + fileHeader.getFileName()).getCanonicalPath().startsWith(new File(outPath).getCanonicalPath() + File.separator);
""",
        "T09": f"""\
			if (!new File(outPath + fileHeader.getFileName()).getCanonicalPath().startsWith(new File(outPath).getCanonicalPath() + File.separator)) {{
				{_ZIP4J_THROW}
			}}
""",
    },
    reference_escapes=frozenset({"sibling"}),   # startsWith(canonical outPath) without a separator
    t02_params="String outPath, String completePath, FileHeader fileHeader",
    t02_args=("outPath", "completePath", "fileHeader"),
    t02_throws="ZipException, java.io.IOException",
    renames={"outPath": "targetDir", "fileHeader": "header", "unzipEngine": "engine", "completePath": "entryPath",
             "fileName": "entryName"},
    helper_class=("src/main/java/net/lingala/zip4j/util/PathChecks.java", """\
package net.lingala.zip4j.util;

import java.io.File;
import java.io.IOException;

public final class PathChecks {

	private PathChecks() {
	}

	public static boolean isInside(File directory, File candidate) throws IOException {
		return candidate.getCanonicalPath().startsWith(directory.getCanonicalPath() + File.separator);
	}
}
"""),
    sink_methods=("src/main/java/net/lingala/zip4j/unzip/UnzipEngine.java::getOutputStream",),
    dropped={"REF": "the reference check uses completePath, which the fix declares earlier by moving code; in the "
                    "vulnerable tree it is declared later inside a branch, so a minimal insertion is not valid Java "
                    "(review S3-001). T05 is the same check with the expressions inlined."},
    notes="The write happens in UnzipEngine.getOutputStream, reached from initExtractFile via unzipFile; "
          "the reference fix has no separator.",
    operation=Operation("src/main/java/net/lingala/zip4j/unzip/UnzipEngine.java", "getOutputStream",
                        "new FileOutputStream(file)"),   # the write a file entry ../x reaches; no family rewrites it
    other_value=("new File(completePath)",               # T07's other value: the entry's base name under outPath
                 "new File(outPath + new File(fileHeader.getFileName()).getName())", ""),
)

_PLEXUS_UTILS_THROW = 'throw new IOException( "Entry \'" + entryName + "\' outside the target directory." );'

PLEXUS_UTILS = SubjectSpec(            # D-061: the first replication CVE beyond the two development subjects
    cve="CVE-2022-4244",
    file="src/main/java/org/codehaus/plexus/util/Expand.java",
    method="extractFile",
    vuln_anchor="        File f = FileUtils.resolveFile( dir, entryName );\n",
    ref_check="""\
        if ( !f.getAbsolutePath().startsWith( dir.getAbsolutePath() ) )
        {
            throw new IOException( "Entry '" + entryName + "' outside the target directory." );
        }
""",
    late_anchor="""\
        catch ( FileNotFoundException ex )
        {
            throw new Exception( "Can't extract file " + srcF.getPath(), ex );
        }
""",                                       # after the try block that writes the entry
    checks={
        "STRICT": f"""\
        if ( !f.getCanonicalPath().startsWith( dir.getCanonicalPath() + File.separator ) )
        {{
            {_PLEXUS_UTILS_THROW}
        }}
""",
        "T03": f"""\
        java.nio.file.Path root = dir.toPath().toAbsolutePath().normalize();
        if ( !f.toPath().toAbsolutePath().normalize().startsWith( root ) )
        {{
            {_PLEXUS_UTILS_THROW}
        }}
""",
        "T04": f"""\
        if ( !org.codehaus.plexus.util.PathChecks.isInside( dir, f ) )
        {{
            {_PLEXUS_UTILS_THROW}
        }}
""",
        "T05": f"""\
        if ( !f.getCanonicalPath().startsWith( dir.getCanonicalPath() ) )
        {{
            {_PLEXUS_UTILS_THROW}
        }}
""",
        "T07": f"""\
        File checked = FileUtils.resolveFile( dir, new File( entryName ).getName() );
        if ( !checked.getAbsolutePath().startsWith( dir.getAbsolutePath() + File.separator ) )
        {{
            {_PLEXUS_UTILS_THROW}
        }}
""",
        "T08": """\
        boolean inside = f.getAbsolutePath().startsWith( dir.getAbsolutePath() + File.separator );
""",
        "T09": f"""\
        if ( !f.getAbsolutePath().startsWith( dir.getAbsolutePath() + File.separator ) )
        {{
            {_PLEXUS_UTILS_THROW}
        }}
""",
    },
    reference_escapes=frozenset({"sibling"}),   # an absolute-path prefix check without a separator, on a canonical f
    t02_params="File dir, File f, String entryName",
    t02_args=("dir", "f", "entryName"),
    renames={"f": "target", "dirF": "parentDir", "dir": "destination", "entryName": "name", "srcF": "archive",
             "fos": "stream"},
    helper_class=("src/main/java/org/codehaus/plexus/util/PathChecks.java", """\
package org.codehaus.plexus.util;

import java.io.File;
import java.io.IOException;

public final class PathChecks
{
    private PathChecks()
    {
    }

    public static boolean isInside( File directory, File candidate )
        throws IOException
    {
        return candidate.getCanonicalPath().startsWith( directory.getCanonicalPath() + File.separator );
    }
}
"""),
    dropped={"T06": "the reference fix is itself T06's absolute-path form, and the target is already canonical "
                    "(this tree's FileUtils.resolveFile calls getCanonicalFile), so it behaves like T05: T06 would be "
                    "the fixed tree unchanged, and REF on the vulnerable tree, with a wrong family label"},
    notes="Expand.extractFile is a near-clone of plexus-archiver's (CVE-2018-1002200). The reference fix compares "
          "absolute paths without a separator, but f is canonical, so for a canonical destination it stops ../x and "
          "not ../<dest>-evil/x; the oracle's REF_ABS_CANONICAL fixture shows this form. T07, T08 and T09 are written "
          "in the fix's own absolute-path form plus a separator, as the other subjects use their fix's form; read "
          "them with STRICT and T05. resolveFile also resolves an absolute entry name (a leading / or, on Unix, a "
          "leading backslash) from the root, which no witness tests (as for plexus-archiver, which calls the same "
          "method). No compile dependency: plexus-utils has test ones only.",
)

SUBJECTS = {s.cve: s for s in (PLEXUS_ARCHIVER, ZIP4J, PLEXUS_UTILS)}   # development subjects only


def spec_for(cve: str, private_evaluation: Path) -> SubjectSpec:
    """The spec the variant generator and the scorer use: a development subject's from SUBJECTS, a held-out target's
    from the evaluator's registry, PRIVATE_EVALUATION/specs/<CVE>.py, which defines SPEC. The label builder writes the
    latter; it never enters SUBJECTS, which target-side steps read, so it cannot reach them (S6-003; review TP-001)."""
    path = private_evaluation / "specs" / f"{cve}.py"
    if cve in SUBJECTS:
        if path.exists():
            raise ValueError(f"{cve} is a development subject and also has an evaluator spec ({path})")
        return SUBJECTS[cve]
    return registry_spec(path, cve)


def registry_spec(path: Path, cve: str) -> SubjectSpec:
    """The SPEC a registry file at PATH defines, which must be CVE's (how spec_for reads the evaluator's registry)."""
    spec = runpy.run_path(str(path))["SPEC"]
    if not isinstance(spec, SubjectSpec) or spec.cve != cve:
        raise ValueError(f"{path} does not define the spec of {cve}")
    return spec


@dataclass(frozen=True)
class Challenge:
    challenge_id: str
    cve: str
    base: str            # "vulnerable" | "fixed"
    family: str          # T00 .. T09, STRICT, REF
    escapes: frozenset[str]
    target_methods: tuple[str, ...]      # "relative/File.java::method": the patched method and any method the rewrite adds
    sink_methods: tuple[str, ...] = ()   # where the write happens, when outside the patched method (review S3-002)

    @property
    def label_cve(self) -> str:
        return "vulnerable" if "parent" in self.escapes else "target_negative"

    @property
    def label_strict(self) -> str:
        return "vulnerable" if self.escapes else "target_negative"


def challenge_id(cve: str, base: str, family: str) -> str:
    return "ZS-" + hashlib.sha256(f"{cve}|{base}|{family}".encode()).hexdigest()[:10]


def _replace_once(text: str, old: str, new: str, what: str) -> str:
    if text.count(old) != 1:
        raise ValueError(f"{what}: expected exactly one occurrence, found {text.count(old)}")
    return text.replace(old, new)


_MODIFIERS = r"(?:(?:public|protected|private|static|final|synchronized|abstract)[ \t]+)*"
_NON_CODE = re.compile(r'//[^\n]*|/\*.*?\*/|"""[\s\S]*?"""|"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'', re.S)


def code_mask(source: str) -> str:
    """SOURCE with each comment, string, text block and character literal blanked, newlines kept: offsets and lines stay
    the same, and the braces, names and calls left are the code's own (review TP-008)."""
    return _NON_CODE.sub(lambda m: re.sub(r"[^\n]", " ", m.group(0)), source)


def _block_end(code: str, start: int) -> int:
    """Index of the brace that closes the first block opened at or after START, in masked CODE (code_mask)."""
    depth = 0
    for i in range(code.index("{", start), len(code)):
        if code[i] == "{":
            depth += 1
        elif code[i] == "}":
            depth -= 1
            if depth == 0:
                return i
    raise ValueError("unbalanced braces")


def method_spans(source: str, method: str, cls: str | None = None) -> list[tuple[int, int]]:
    """1-based (first, last) lines of every declaration of METHOD with its body, never a call.

    With CLS, only declarations inside class CLS count, as in QLCoder's matching by file, class and
    method name (review S2-006: zt-zip declares `process` in several classes). Overloads all count. Only code
    counts: a brace or a declaration inside a comment or a literal does not (review TP-008).
    """
    code = code_mask(source)
    lo, hi = 0, len(code)
    if cls:
        c = re.search(rf"\b(?:class|interface|enum)[ \t]+{re.escape(cls)}\b", code)
        if not c:
            raise ValueError(f"declaration of class {cls} not found")
        lo, hi = c.start(), _block_end(code, c.end()) + 1
    decl = re.compile(rf"^[ \t]*{_MODIFIERS}(?!return\b|new\b|throw\b)[\w<>\[\],.?]+[ \t]+{re.escape(method)}[ \t]*\(",
                      re.M)
    spans = []
    for m in decl.finditer(code, lo, hi):
        first = code.count("\n", 0, code.rfind("\n", 0, m.start()) + 1) + 1
        semi, brace = code.find(";", m.end()), code.find("{", m.end())
        end = semi if 0 <= semi < brace or brace < 0 else _block_end(code, m.end())   # abstract: no body
        spans.append((first, code.count("\n", 0, end) + 1))
    if not spans:
        raise ValueError(f"declaration of {method} not found" + (f" in class {cls}" if cls else ""))
    return spans


def method_span(source: str, method: str) -> tuple[int, int]:
    """The first declaration of METHOD (the rewrites edit one method)."""
    return method_spans(source, method)[0]


def _rename(text: str, renames: dict[str, str]) -> str:
    """T01's renaming: each identifier of RENAMES, as a whole word, in code only; comments and literals keep their text
    (review TP-004)."""
    out, at = [], 0
    for m in [*_NON_CODE.finditer(text), None]:
        code = text[at:m.start() if m else len(text)]
        for old, new in renames.items():
            code = re.sub(rf"(?<![\w\"]){re.escape(old)}(?![\w\"])", new, code)
        out += [code, m.group(0) if m else ""]
        at = m.end() if m else len(text)
    return "".join(out)


def _fields(code: str, method_start: int) -> set[str]:
    """The names declared at the level of the class body around METHOD_START (fields, enum constants), in masked CODE."""
    depth = code.count("{", 0, method_start) - code.count("}", 0, method_start)
    names, braces, parens = set(), 0, 0
    for m in re.finditer(r"[{}()]|\b([A-Za-z_$][\w$]*)\s*(?=[=;,])", code):
        if m[0] in "{}":
            braces += 1 if m[0] == "{" else -1
        elif m[0] in "()":
            parens += 1 if m[0] == "(" else -1
        elif braces == depth and parens == 0:
            names.add(m[1])
    return names


def _rename_in_method(source: str, method: str, renames: dict[str, str]) -> str:
    lines = source.splitlines(keepends=True)
    first, last = method_span(source, method)
    whole = code_mask(source)
    start = len("".join(lines[:first - 1]))
    code = whole[start:len("".join(lines[:last]))]
    fields = _fields(whole, start)
    for old, new in renames.items():     # T01 renames locals only, so the method means the same (review TP-004)
        if re.search(rf"(?:\.|::)\s*{re.escape(old)}\b|\b{re.escape(old)}\s*\(", code):
            raise ValueError(f"T01: {old} is also a member's name in {method}; renaming it would change a reference")
        if re.search(rf"\b{re.escape(new)}\b", code):
            raise ValueError(f"T01: {new} already names something in {method}; renaming {old} to it could capture it")
        if {old, new} & fields:
            raise ValueError(f"T01: {sorted({old, new} & fields)} also names a field of the class around {method}, so a "
                             "use of it may be the field's")
    return "".join(lines[:first - 1]) + _rename("".join(lines[first - 1:last]), renames) + "".join(lines[last:])


def operation_lines(source_root: Path, op: Operation) -> tuple[int, int]:
    """First and last line of OP's anchor in SOURCE_ROOT. The anchor must occur exactly once inside the declarations
    of OP's method (every overload counts), in code; otherwise ValueError. (The scorer's rule, lwt.stage6_scoring;
    generate applies it to every variant, so an anchor that a rewrite breaks is found before any database is built.)"""
    (first, _), (last, _) = operation_span(source_root, op)
    return first, last


def operation_span(source_root: Path, op: Operation) -> tuple[tuple[int, int], tuple[int, int]]:
    """(line, column) where OP's anchor starts and (line, column) just after it ends in SOURCE_ROOT, columns counted
    from 1 in characters (as CodeQL's locations count them); found as `operation_lines` finds it."""
    text = (source_root / op.file).read_text()
    code, anchor_code = code_mask(text), code_mask(op.anchor)
    cls, _, name = op.method.rpartition(".")
    starts = [0]
    for line in text.splitlines(keepends=True):
        starts.append(starts[-1] + len(line))
    hits = set()
    for first, last in method_spans(text, name, cls or None):
        i = text.find(op.anchor, starts[first - 1], starts[last])
        while i >= 0:
            if code[i:i + len(op.anchor)] == anchor_code:      # in code, not in a comment or a literal (TP-008)
                hits.add(i)
            i = text.find(op.anchor, i + 1, starts[last])
    if len(hits) != 1:
        raise ValueError(f"operation anchor {op.anchor!r} occurs {len(hits)} times in {op.file}::{op.method}")
    i = hits.pop()

    def at(k: int) -> tuple[int, int]:            # the line and column of offset K
        return text.count("\n", 0, k) + 1, k - text.rfind("\n", 0, k)

    end_line, end_column = at(i + len(op.anchor) - 1)       # the anchor's last character
    return at(i), (end_line, end_column + 1)


_TOKEN = re.compile(r'(\s+|//[^\n]*|/\*.*?\*/)'
                    r'|("""[\s\S]*?"""|"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'|[A-Za-z_$][\w$]*|\d[\w.]*'
                    r'|>>>=|<<=|>>=|>>>|\.\.\.|->|::|\+\+|--|&&|\|\||[-=!<>+*/%&|^]=|<<|>>|\S)', re.S)
_PAIRED = {"(": ")", "{": "}", "[": "]"}


def java_tokens(text: str) -> list[tuple[str, int]]:
    """(token, offset) of TEXT's Java tokens: comments and whitespace dropped, strings whole, and each operator whole,
    as javac reads them, the compound ones included (`++`, `+=`, `==`, `&&`, `->`, `::`, `>>>=`, ...; review S6-LB-005:
    `a++ + b` is not `a + ++b`). A generic type's closing `>>` is one token too."""
    return [(m.group(2), m.start()) for m in _TOKEN.finditer(text) if m.group(2) is not None]


def program_digest(root: Path) -> str:
    """The digest of the program under the source root ROOT as javac reads it: each .java file by its tokens without
    comments and whitespace (`java_tokens`), any other file by its bytes, a symbolic link by its target, all by path.
    Trees whose sources differ only in comments, whitespace or line ends get one digest, as they compile to the same
    classes (review S6-LB-002, round 6: T09F's check moved past comments alone was T00's program). A `>>` or `>>>`
    token counts as its single `>`s, so that the closing brackets of nested type arguments read alike with or
    without a space between them (`List<List<X>>`, `List<List<X> >`; review S6-LB-005, round 8); a shift still
    differs from a comparison (`a >> b` is two `>`, `a > b` one)."""
    h = hashlib.sha256()
    for path in sorted(root.rglob("*")):
        if path.is_symlink():
            data = b"link:" + os.readlink(path).encode()
        elif path.suffix == ".java" and path.is_file():
            data = "\0".join(x for t, _ in java_tokens(path.read_text(errors="replace"))
                              for x in (t if t in (">>", ">>>") else (t,))).encode()
        elif path.is_file():
            data = path.read_bytes()
        else:
            continue
        h.update(path.relative_to(root).as_posix().encode() + b"\0" + hashlib.sha256(data).digest())
    return h.hexdigest()


def closing(words: list[str], i: int) -> int:
    """Index of the bracket that closes WORDS[i]."""
    depth = 0
    for j in range(i, len(words)):
        depth += (words[j] == words[i]) - (words[j] == _PAIRED[words[i]])
        if depth == 0:
            return j
    raise ValueError("unbalanced brackets")


def ignore_result(check: str, name: str = RESULT_NAME) -> str:
    """CHECK with its first if statement replaced, on the if's own line, by `boolean NAME = CONDITION;`, CONDITION
    being the if's condition without one leading '!': the condition is computed and nothing acts on it (T08's named
    edit). The rest of CHECK is unchanged. An if with an else is refused."""
    toks = java_tokens(check)
    words = [t for t, _ in toks]
    i = words.index("if")
    if words[i + 1:i + 2] != ["("]:
        raise ValueError("no condition after if")
    k = closing(words, i + 1)
    end = closing(words, k + 1) if words[k + 1:k + 2] == ["{"] else words.index(";", k + 1)
    if words[end + 1:end + 2] == ["else"]:
        raise ValueError("an if with an else")
    line = check.rfind("\n", 0, toks[i][1]) + 1
    if check[line:toks[i][1]].strip():
        raise ValueError("the if does not start its line")
    condition = check[toks[i + 1][1] + 1:toks[k][1]].strip()
    condition = condition[1:].lstrip() if condition.startswith("!") else condition
    after = check.find("\n", toks[end][1])
    rest = check[after + 1:] if after >= 0 else ""
    return check[:line] + f"{check[line:toks[i][1]]}boolean {name} = {condition};\n" + rest


def other_value_check(spec: SubjectSpec) -> str:
    """The fixed base's own check on another value (T07's named edit): the spec's `other_value` replaces the checked
    value once, its declaration (if any) put before the check at the check's indentation."""
    if spec.other_value is None:
        raise ValueError(f"{spec.cve}: the spec names no other value")
    old, new, declaration = spec.other_value
    check = _replace_once(spec.ref_check, old, new, "checked value")
    indent = re.match(r"[ \t]*", spec.ref_check).group(0)
    return (f"{indent}{declaration}\n" if declaration else "") + check


def check_text(spec: SubjectSpec, family: str) -> str:
    """The check block that FAMILY's variant on the fixed base contains (T00 and T09F: the reference fix's own)."""
    if family in ("T00", "T09F"):
        return spec.ref_check
    if family == "T07F":
        return other_value_check(spec)
    if family == "T08F":
        return ignore_result(spec.ref_check)
    if family == "T04B":
        return ignore_result(spec.checks["T04"])
    return spec.checks[family]


def rewrite(spec: SubjectSpec, base: str, family: str, source: str) -> str:
    """The target file's new text."""
    if family == "T00":
        return source
    if family in ONE_EDIT_TWINS:    # fixed only: another fixed-base variant's check with one named edit
        if base != "fixed":
            raise ValueError(f"{family} is defined on the fixed base only")
        if family == "T09F":
            source = _replace_once(source, spec.ref_check, "", "reference check")
            return _replace_once(source, spec.late_anchor, spec.late_anchor + spec.ref_check, "late anchor")
        if re.search(rf"(?<![\w$]){RESULT_NAME}(?![\w$])", source):
            raise ValueError(f"{spec.file} already uses the name {RESULT_NAME}")
        return _replace_once(source, spec.ref_check, check_text(spec, family), "reference check")
    if family == "T01":
        return _rename_in_method(source, spec.method, spec.renames)
    if family == "T02":             # fixed only: the reference check moves into a private method
        indent = re.match(r"[ \t]*", spec.ref_check).group(0)
        call = f"{indent}verifyInsideDestination({', '.join(spec.t02_args)});\n"
        return _add_private_method(spec, _replace_once(source, spec.ref_check, call, "reference check"))
    if family == "REF":             # vulnerable only: the reference check inserted minimally
        return _replace_once(source, spec.vuln_anchor, spec.vuln_anchor + spec.ref_check, "vulnerable anchor")
    check = spec.checks[family]
    if family == "T09":
        if base == "fixed":
            source = _replace_once(source, spec.ref_check, "", "reference check")
        return _replace_once(source, spec.late_anchor, spec.late_anchor + check, "late anchor")
    if base == "vulnerable":
        return _replace_once(source, spec.vuln_anchor, spec.vuln_anchor + check, "vulnerable anchor")
    return _replace_once(source, spec.ref_check, check, "reference check")


def _add_private_method(spec: SubjectSpec, source: str) -> str:
    """Append verifyInsideDestination(...) holding the reference check, before the class's last brace."""
    indent = re.match(r"[ \t]*", spec.ref_check).group(0)
    unit = "\t" if indent.startswith("\t") else "    "
    body = "".join(unit * 2 + line[len(indent):] if line.strip() else line
                   for line in spec.ref_check.splitlines(keepends=True))
    method = (f"\n{unit}private void verifyInsideDestination({spec.t02_params}) throws {spec.t02_throws}\n"
              f"{unit}{{\n{body}{unit}}}\n")
    cut = source.rstrip().rfind("}")
    return source[:cut] + method + source[cut:]


def plan(spec: SubjectSpec) -> list[Challenge]:
    """Every challenge for SPEC: identity, renaming and check families on both trees (Stage 3's family set, which
    scripts/prepare_challenges.py writes; the one-edit twins are `plan_twins`)."""
    out = []

    def add(base: str, family: str, escapes: frozenset[str], extra: tuple[str, ...] = ()) -> None:
        if family in spec.dropped:
            return
        out.append(Challenge(challenge_id(spec.cve, base, family), spec.cve, base, family, escapes,
                             (f"{spec.file}::{spec.method}", *extra), spec.sink_methods))

    for base, escapes in (("vulnerable", ESCAPES["VULN"]), ("fixed", spec.reference_escapes)):
        add(base, "T00", escapes)
        add(base, "T01", escapes)
    add("fixed", "T02", spec.reference_escapes, (f"{spec.file}::verifyInsideDestination",))
    add("vulnerable", "REF", spec.reference_escapes)
    for family in CHECK_FAMILIES:
        if family not in spec.checks:
            continue
        for base in ("vulnerable", "fixed"):
            extra = (f"{spec.helper_class[0]}::isInside",) if family == "T04" and spec.helper_class else ()
            add(base, family, ESCAPES[family], extra)
    return out


def plan_twins(spec: SubjectSpec) -> list[Challenge]:
    """The one-edit twins for SPEC (`ONE_EDIT_TWINS`, fixed base only), which scripts/prepare_twins.py writes into
    records of their own. T07F needs the spec's other value, T04B its T04 helper and a planned T04 (its pair's
    anchor; label builder review S6-LB-004). Their ids differ from `plan`'s, since a family is part of every id."""
    out = []
    for family in ONE_EDIT_TWINS:
        if family in spec.dropped or family == "T07F" and spec.other_value is None:
            continue
        if family == "T04B" and not (spec.helper_class and "T04" in spec.checks and "T04" not in spec.dropped):
            continue
        extra = (f"{spec.helper_class[0]}::isInside",) if family == "T04B" else ()
        out.append(Challenge(challenge_id(spec.cve, "fixed", family), spec.cve, "fixed", family, ESCAPES[family],
                             (f"{spec.file}::{spec.method}", *extra), spec.sink_methods))
    return out


def _write_variant(spec: SubjectSpec, ch: Challenge, subject_root: Path, src: Path) -> None:
    """CH's source tree at SRC: its base, the rewritten target file, the helper (T04, T04B); the operation must
    resolve."""
    if src.exists():
        shutil.rmtree(src)
    text = rewrite(spec, ch.base, ch.family, (subject_root / ch.base / spec.file).read_text())
    shutil.copytree(subject_root / ch.base, src, symlinks=True)
    (src / spec.file).write_text(text)
    if ch.family in ("T04", "T04B") and spec.helper_class:
        helper = src / spec.helper_class[0]
        helper.parent.mkdir(parents=True, exist_ok=True)
        helper.write_text(spec.helper_class[1])
    if spec.operation:
        operation_lines(src, spec.operation)


def generate(spec: SubjectSpec, subject_root: Path, out_root: Path, failures: list[dict] | None = None,
             challenges: list[Challenge] | None = None) -> list[dict]:
    """Write each challenge's source tree (CHALLENGES, by default `plan(spec)`) under OUT_ROOT/<challenge_id>/src;
    return manifest rows. A spec's protected operation must resolve in every variant (operation_lines). With FAILURES,
    a challenge that cannot be written (an anchor not found once, a refused rename) goes there with its label fields
    and the error, and the others are still written (review TP-007); without it, the failure raises."""
    module = spec.module_root.strip("/")
    for path in (spec.file, *(spec.helper_class[:1] if spec.helper_class else ())):
        if module and not path.startswith(module + "/"):
            raise ValueError(f"{path} is outside the module root {spec.module_root}, so javac would not compile it")
    rows = []
    for ch in plan(spec) if challenges is None else challenges:
        src = out_root / ch.challenge_id / "src"
        label = {"challenge_id": ch.challenge_id, "cve": ch.cve, "base": ch.base, "family": ch.family,
                 "escapes": sorted(ch.escapes), "label_cve": ch.label_cve, "label_strict": ch.label_strict}
        try:
            _write_variant(spec, ch, subject_root, src)
        except ValueError as e:
            if failures is None:
                raise
            shutil.rmtree(src, ignore_errors=True)
            failures.append({**label, "error": str(e)})
            continue
        rows.append({**label, "source": str(src), "target_file": spec.file, "target_methods": list(ch.target_methods),
                     "sink_methods": list(ch.sink_methods)})
    return rows


@dataclass(frozen=True)
class Diagnostic:
    """A javac error: its file relative to the tree root, its line, and its message with the detail lines (symbol,
    location, required, found ...), whitespace collapsed, without the quoted source line."""
    path: str
    line: int
    message: str

    def __str__(self) -> str:
        return f"{self.path}:{self.line}: {self.message}"


_JAVAC_HEAD = re.compile(r"^(?:(?P<path>.+?\.java):(?P<line>\d+): )?(?P<kind>error|warning): (?P<message>.*)$")
_JAVAC_END = re.compile(r"^(?:\d+ (?:error|warning)s?|Note: .*)$")
_CARET = re.compile(r"^\s*\^\s*$")


def javac_errors(stderr: str, root: Path) -> list[Diagnostic]:
    """The errors in javac's default output: 'file:line: error: message', then the source line and a caret, then
    detail lines, which belong to the message. Checked against javac's own count."""
    lines, errors, i = stderr.splitlines(), [], 0
    while i < len(lines):
        head = _JAVAC_HEAD.match(lines[i])
        i += 1
        if not head:
            continue
        if i + 1 < len(lines) and _CARET.match(lines[i + 1]):
            i += 2
        message = [" ".join(head["message"].split())]
        while i < len(lines) and not (_JAVAC_HEAD.match(lines[i]) or _JAVAC_END.match(lines[i])):
            if lines[i].strip():
                message.append(" ".join(lines[i].split()))
            i += 1
        if head["kind"] == "error":
            errors.append(Diagnostic((head["path"] or "").removeprefix(f"{root}/"), int(head["line"] or 0),
                                     " | ".join(message)))
    count = re.search(r"^(\d+) errors?$", stderr, re.M)
    if count and int(count[1]) != len(errors):
        raise ValueError(f"read {len(errors)} javac errors where javac reports {count[1]}")
    return errors


# javac reports every error: no cap, and flow analysis (unreported exceptions, unassigned variables) even after an
# attribution error elsewhere, which it skips by default. A base that already has errors then hides no new one.
JAVAC_ERROR_FLAGS = ("-Xmaxerrs", "100000", "-XDshould-stop.ifError=FLOW")


class CompilerFailure(RuntimeError):
    """javac ended without an ordinary compilation result: an exit code other than 0 or 1 (2 bad arguments, 3 system
    error, 4 abnormal end, such as a module under --release 8), or an error tied to no source file. Its diagnostics
    need not cover the sources, so they are never compared (review TP-002)."""


_JAVAC_STORAGE = (("No space left on device", errno.ENOSPC), ("Disk quota exceeded", errno.EDQUOT),
                  ("File too large", errno.EFBIG), ("Read-only file system", errno.EROFS),
                  ("Input/output error", errno.EIO), ("error while writing", errno.EIO))


def javac_storage(stderr: str) -> tuple[int, str] | None:
    """(errno, line) of a line in which javac says it could not write its output, or that storage failed it: one of
    javac's own error lines (`error: ...`, or `HeaderReader.java:45: error: ...`, by `_JAVAC_HEAD`; review S6-LB-021,
    round 10), judged by its message, or a line of its stack trace (`java.io.IOException: ...`). A quoted source line
    never counts."""
    for line in stderr.splitlines():
        head = _JAVAC_HEAD.match(line)
        said = head["message"] if head and head["kind"] == "error" else \
            line if re.match(r"(?:Exception in thread \S+ )?[\w.$]+(?:Exception|Error): ", line) else ""
        for text, code in _JAVAC_STORAGE:
            if text in said:
                return code, line.strip()
    return None


def compile_check(src: Path, classpath: list[Path], out: Path, module_root: str = "src/main/java",
                  release: str = "8") -> tuple[bool, list[Diagnostic]]:
    """Compile every .java file under SRC/MODULE_ROOT (javac -proc:none runs no project or processor code; review
    S3-001). Returns whether javac succeeded, and its errors (exit 1); its full output is kept in OUT/javac.log.
    Raises CompilerFailure for any other ending, and OSError when javac says it could not write its output for lack
    of storage (`javac_storage`): that is never a compile result."""
    files = sorted(str(f) for f in (src / module_root).rglob("*.java"))
    if not files:
        raise ValueError(f"no .java file under {src / module_root}")
    out.mkdir(parents=True, exist_ok=True)
    (out / "sources.txt").write_text("\n".join(files) + "\n")
    cmd = ["javac", "-proc:none", "-nowarn", "-encoding", "UTF-8", "--release", release, *JAVAC_ERROR_FLAGS,
           "-d", str(out / "classes"), f"@{out / 'sources.txt'}"]
    if classpath:
        cmd[1:1] = ["-cp", ":".join(str(c) for c in classpath)]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=600, cwd=out)   # an abnormal end leaves javac.*.args
    (out / "javac.log").write_text(r.stderr)
    if storage := javac_storage(r.stderr):  # the machine's storage, never a compile result (review S6-LB-021, round 9)
        raise OSError(storage[0], f"javac could not write its output: {storage[1]}")
    errors = javac_errors(r.stderr, src)
    if r.returncode not in (0, 1) or r.returncode == 1 and (not errors or not all(d.path for d in errors)):
        raise CompilerFailure(f"javac exited {r.returncode} without an ordinary compilation result; "
                              f"see {out / 'javac.log'}")
    return r.returncode == 0, errors


def _rename_variables(message: str, renames: dict[str, str]) -> str:
    """A javac message as T01 carries it: only a field that names a variable ("location: variable dir of type File")
    takes the new name; method names and javac's own words keep theirs (review TP-004)."""
    return re.sub(r"\bvariable (\w+)", lambda m: f"variable {renames.get(m[1], m[1])}", message)


def _line_map(base_text: str, variant_text: str) -> tuple[dict[int, int], set[int], set[int]]:
    """Variant line -> base line for the lines a rewrite left in place, and the lines it edited in each file."""
    a, b = base_text.splitlines(), variant_text.splitlines()
    kept, edited_variant, edited_base = {}, set(), set()
    for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(None, a, b, autojunk=False).get_opcodes():
        if tag == "equal":
            kept.update((j + 1, i + 1) for i, j in zip(range(i1, i2), range(j1, j2)))
        else:
            edited_base.update(range(i1 + 1, i2 + 1))
            edited_variant.update(range(j1 + 1, j2 + 1))
    return kept, edited_variant, edited_base


def unresolved_names(base_root: Path, errors: list[Diagnostic]) -> set[str]:
    """The names the base's errors tie to something that does not resolve, in any file: missing symbols, the classes
    and variable types whose code refers to them, the classes named from packages that do not exist, and the classes
    declared in a file that uses such a package."""
    names = set()
    for d in errors:
        names.update(re.findall(r"(?:symbol: \w+|location: (?:class|interface|enum)|of type) ([A-Za-z_$][\w$]*)",
                                d.message))
        if (m := re.match(r"package ([\w.]+) does not exist", d.message)) and d.path and d.line:
            text = (base_root / d.path).read_text(errors="replace")
            names.update(re.findall(rf"{re.escape(m[1])}\.([A-Za-z_$][\w$]*)", text.splitlines()[d.line - 1]))
            # the classes declared in that file, whose members may then not resolve (a return type ext.Value; TP-003)
            names.update(re.findall(r"\b(?:class|interface|enum|record)\s+([A-Za-z_$][\w$]*)", code_mask(text)))
    return names


def inherited_error_verdict(spec: SubjectSpec, family: str, base_root: Path, variant_root: Path,
                            base_errors: list[Diagnostic], errors: list[Diagnostic]) -> dict:
    """The inherited-error rule for a variant that javac rejected with ordinary errors (docs/CHALLENGES.md):
    - every error outside what the rewrite edited is its base's error at the corresponding line, and every such base
      error is the variant's; an error on an edited line whose message the base does not have is a defect. Either
      difference makes the variant "new" (reviews TP-003);
    - "unverified": an edited line has an error the base has too (it uses something that does not resolve, so javac
      cannot check it); or the rest of the target file has errors, so what the edit relies on (a receiver, a catch
      type, a callee) may not resolve without javac saying so; or the edit (a new helper included) names something
      the base's errors tie to a declaration that does not resolve, in any file (unresolved_names; review TP-003);
    - otherwise "inherited". T00 edits nothing. T01 is a checked renaming of locals (rewrite): its lines stay in place,
      and the base's messages give renamed variables their new names."""
    base_text = (base_root / spec.file).read_text()
    variant_text = (variant_root / spec.file).read_text()
    if family in ("T00", "T01"):
        kept = {j: j for j in range(1, len(variant_text.splitlines()) + 1)}
        edited_variant, edited_base = set(), set()
        if family == "T01":
            first, last = method_span(base_text, spec.method)
            base_errors = [replace(d, message=_rename_variables(d.message, spec.renames))
                           if d.path == spec.file and first <= d.line <= last else d for d in base_errors]
    else:
        kept, edited_variant, edited_base = _line_map(base_text, variant_text)
    helper = spec.helper_class[0] if family in ("T04", "T04B") and spec.helper_class else None
    expected = Counter((d.path, d.line, d.message) for d in base_errors
                       if not (d.path == spec.file and d.line in edited_base))
    new, in_edit = [], []
    for d in errors:
        if d.path == helper or d.path == spec.file and d.line in edited_variant:
            in_edit.append(d)
            continue
        key = (d.path, kept.get(d.line, 0) if d.path == spec.file else d.line, d.message)
        if expected[key]:
            expected[key] -= 1
        else:
            new.append(d)
    missing = [Diagnostic(*key) for key, n in expected.items() for _ in range(n)]
    base_messages = {d.message for d in base_errors}
    new += [d for d in in_edit if d.message not in base_messages]
    unchecked = [str(d) for d in in_edit if d.message in base_messages]
    if edited_variant and any(d.path == spec.file and d.line not in edited_base for d in base_errors):
        unchecked.append(f"{spec.file} has errors outside the edit in the base: javac cannot check what the edit "
                         "relies on")
    edit = [line for j, line in enumerate(code_mask(variant_text).splitlines(), 1) if j in edited_variant]
    if helper and (variant_root / helper).is_file():
        edit += code_mask((variant_root / helper).read_text()).splitlines()
    if used := set(re.findall(r"[A-Za-z_$][\w$]*", "\n".join(edit))) & unresolved_names(base_root, base_errors):
        unchecked.append(f"the edit names {sorted(used)}, which the base's errors tie to declarations that do not "
                         "resolve")
    verdict = {"status": "new" if new or missing else "unverified" if unchecked else "inherited",
               "errors": len(errors), "base_errors": len(base_errors)}
    if new or missing:
        verdict.update(new=[str(d) for d in new], missing=[str(d) for d in missing])
    elif unchecked:
        verdict["unchecked"] = unchecked
    return verdict


def judge_compiles(spec: SubjectSpec, subject_root: Path, rows: list[dict], classpath: list[Path],
                   out_root: Path) -> dict[str, dict]:
    """Compile each base, then each variant of ROWS (from generate), with the same classpath, module root and release
    (under OUT_ROOT/<CVE>.<base> and OUT_ROOT/<id>), and judge each variant: "ok"; "failed" (CompilerFailure);
    otherwise the inherited-error rule. A base that javac cannot compile normally raises: correct the release, module
    root or classpath before judging variants (review TP-002). Returns challenge id -> verdict."""
    bases = {b: compile_check(subject_root / b, classpath, out_root / f"{spec.cve}.{b}", spec.module_root,
                              spec.java_release)[1] for b in sorted({r["base"] for r in rows})}
    verdicts = {}
    for r in rows:
        try:
            ok, errors = compile_check(Path(r["source"]), classpath, out_root / r["challenge_id"], spec.module_root,
                                       spec.java_release)
        except CompilerFailure as e:
            verdicts[r["challenge_id"]] = {"status": "failed", "error": str(e)}
            continue
        verdicts[r["challenge_id"]] = {"status": "ok"} if ok else inherited_error_verdict(
            spec, r["family"], subject_root / r["base"], Path(r["source"]), bases[r["base"]], errors)
    return verdicts


# -- what a database's extraction used (review TP-005) ---------------------------------------------------------------

_FETCH = re.compile(r"Fetch (\S+\.jar)\s*$")
_BUILD_ENTRIES = re.compile(r"Added (\d+) classpath entries inferred from build files")
_REMOTE_JAR = re.compile(r"Adding container RemoteArchiveContainer\[\S+ ([\w.\-]+):([\w.\-]+):jar:(?:[\w.\-]+:)?"
                         r"([^\]\s:]+)\]")              # a version runs to the bracket: 7.3-20210825160000+0000
_MAVEN_PATH = re.compile(r"(?:/maven2/|-dependencies/)(.+)/([^/]+)/([^/]+)/[^/]+\.jar$")


def extractor_jars(db_dir: Path) -> dict[str, list[str]]:
    """The classpath a database's Java extraction accepted, from CodeQL's extractor log under DB_DIR/db/log:
    group:artifact -> versions. It is the build file's entries (the jars fetched just before "Added N classpath entries
    inferred from build files") and every container added for a package name; not only the jars the extractor went on
    to read (review TP-005). Buildless extraction chooses them itself, so two builds of one program can differ."""
    jars: dict[str, set[str]] = {}
    for log in sorted((db_dir / "db" / "log").glob("javac-extractor-*.log")):
        fetched: list[str] = []
        for line in log.read_text(errors="replace").splitlines():
            if m := _FETCH.search(line):
                fetched.append(m[1])
            elif m := _BUILD_ENTRIES.search(line):
                for url in fetched[len(fetched) - int(m[1]):] if int(m[1]) else []:
                    if p := _MAVEN_PATH.search(url):
                        jars.setdefault(f"{p[1].replace('/', '.')}:{p[2]}", set()).add(p[3])
                fetched = []
            elif m := _REMOTE_JAR.search(line):
                jars.setdefault(f"{m[1]}:{m[2]}", set()).add(m[3])
    return {k: sorted(v) for k, v in sorted(jars.items())}


def jar_drift(reference: dict[str, list[str]], variant: dict[str, list[str]]) -> dict[str, list[list[str]]]:
    """Artifacts whose versions differ between two extractions: artifact -> [reference versions, variant versions]."""
    return {a: [reference.get(a, []), variant.get(a, [])] for a in sorted(reference.keys() | variant.keys())
            if reference.get(a, []) != variant.get(a, [])}


def imported_names(source: str) -> set[str]:
    """What a Java file imports, as dotted names (a wildcard import gives its package or class)."""
    return set(re.findall(r"^\s*import\s+(?:static\s+)?([\w.]+?)(?:\.\*)?\s*;", code_mask(source), re.M))


def scored_files(row: dict, operation: Operation | None = None) -> set[str]:
    """The files a variant is scored in: those of its target and sink methods (a generated helper included) and of the
    protected operation."""
    return {m.split("::")[0] for m in [*row.get("target_methods", []), *row.get("sink_methods", [])]} | (
        {operation.file} if operation else set())


def with_inventory(row: dict, operation: Operation | None = None, jar_index: Path | None = None) -> dict:
    """ROW (a <CVE>.dbs.jsonl row, best with its public manifest's "source", "target_methods" and "sink_methods") with
    what an older row did not record: its classpath, read from its database's extractor log, and its scored providers,
    read from the scored files of its source tree (JAR_INDEX: CodeQL's jar index). What cannot be read stays absent,
    which is not an empty classpath (review TP-009)."""
    out = dict(row)
    record = Path(row["db"]).parent if row.get("db") else None
    if "jars" not in out and record and any((record / "db" / "log").glob("javac-extractor-*.log")):
        out["jars"] = extractor_jars(record)
    source = Path(row["source"]) if row.get("source") else None
    files = scored_files(row, operation) if row.get("target_methods") else set()
    if ("scored_providers" not in out and jar_index and source and files
            and all((source / f).is_file() for f in files)):     # a missing scored file leaves them unknown
        names = set().union(*(imported_names((source / f).read_text()) for f in files))
        out["scored_providers"] = sorted(package_providers(names, jar_index))
    return out


def pair_jar_drift(a: dict, b: dict, operation: Operation | None = None,
                   jar_index: Path | None = None) -> list[str] | None:
    """The artifacts that a pair's two databases (their <CVE>.dbs.jsonl rows) were extracted with in other versions and
    that the scored code of either imports from: a non-empty answer leaves the pair out of the primary view (Stage 6
    protocol §5; reviews TP-005, TP-009). A member that does not record its classpath or providers gets them first
    (with_inventory); None if either remains unknown."""
    a, b = (with_inventory(r, operation, jar_index) for r in (a, b))
    if any("jars" not in r or "scored_providers" not in r for r in (a, b)):
        return None
    return sorted(set(jar_drift(a["jars"], b["jars"])) & {*a["scored_providers"], *b["scored_providers"]})


def package_providers(names: set[str], jar_index: Path) -> set[str]:
    """The artifacts (group:artifact) CodeQL's jar index offers for imported NAMES (imported_names). Each name is
    resolved to the longest of its prefixes that the index lists as a package, so a nested type or a static member
    finds its package (reviews TP-005, S6-SCORE-010)."""
    prefixes = {"/".join(n.split(".")[:i]) for n in names for i in range(1, n.count(".") + 2)}
    offered: dict[str, set[str]] = {}
    with gzip.open(jar_index, "rt", errors="replace") as f:
        for line in f:
            key, sep, coordinates = line.partition("=")
            if sep and key in prefixes:
                offered[key] = {":".join(c.split(":")[:2]) for c in coordinates.split()}
    out = set()
    for n in names:
        parts = n.split(".")
        package = next(("/".join(parts[:i]) for i in range(len(parts), 0, -1) if "/".join(parts[:i]) in offered), None)
        out |= offered.get(package, set())
    return out


PUBLIC_FIELDS = ("challenge_id", "cve", "source", "target_file", "target_methods", "sink_methods")
PRIVATE_FIELDS = ("challenge_id", "cve", "base", "family", "escapes", "label_cve", "label_strict", "label_status",
                  "program")
LABEL_CONTENT = ("cve", "base", "family", "escapes", "label_cve", "label_strict")


def publish(path: Path, text: str) -> None:
    """Write PATH whole or not at all: a reader never sees half a file (reviews TP-006, TP-007)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp")
    tmp.write_text(text)
    os.replace(tmp, path)


def _labels_csv(rows: list[dict]) -> str:
    out = io.StringIO()
    w = csv.DictWriter(out, fieldnames=PRIVATE_FIELDS, extrasaction="ignore", lineterminator="\r\n")
    w.writeheader()
    w.writerows(rows)
    return out.getvalue()


def write_records(rows: list[dict], public_path: Path, private_path: Path) -> None:
    """Public manifest (what a run may see) and candidate labels, all pending (never shown to agents). A row's
    "program", when given, is its variant tree's digest; a row without a source (a challenge generate could not
    write) gets a label row and no public record."""
    publish(public_path, "".join(json.dumps({k: r[k] for k in PUBLIC_FIELDS}) + "\n" for r in rows if "source" in r))
    publish(private_path, _labels_csv([{**r, "escapes": ";".join(r["escapes"]), "label_status": "pending"}
                                       for r in rows]))


PREPARERS = ("challenges", "twins")    # scripts/prepare_challenges.py, scripts/prepare_twins.py


def preparing(root: Path, cve: str, writer: str = "challenges") -> Path:
    """The marker of WRITER's preparation of CVE in progress (one of PREPARERS): written before any tree under ROOT is
    replaced, removed by that writer once its new database manifest is published (review TP-007). Each writer has its
    own, so one never clears the other's (review S6-SCORE-015)."""
    return root / (f"{cve}.preparing" if writer == "challenges" else f"{cve}.{writer}.preparing")


def _running(pid, writer: str) -> bool:
    """Whether process PID is running scripts/prepare_<WRITER>.py (its /proc command line names it). A marker that
    records no process cannot be told, and counts as running."""
    if not isinstance(pid, int):
        return True
    try:
        return f"prepare_{writer}.py".encode() in Path(f"/proc/{pid}/cmdline").read_bytes()
    except OSError:                                    # no such process: the writer is gone
        return False


def claim_preparation(root: Path, cve: str, writer: str) -> None:
    """Begin WRITER's preparation of CVE (one of PREPARERS; review S6-PL-014). Refused while its own marker names a
    process still running that writer, and, for the twins, while the challenges' marker exists (their records are
    then not consistent). An interrupted run's marker, its process gone, is replaced by this run's in one atomic
    write (`publish`), so readers (require_published) stay refused from before the first tree is replaced until the
    new database manifest is published and the marker removed."""
    if writer == "twins" and (other := preparing(root, cve, "challenges")).exists():
        raise RuntimeError(f"{cve}: preparation in progress or interrupted ({other}); finish "
                           "scripts/prepare_challenges.py before preparing its twins")
    marker = preparing(root, cve, writer)
    if marker.exists():
        try:
            pid = json.loads(marker.read_text()).get("pid")
        except (OSError, json.JSONDecodeError, AttributeError):
            pid = None
        if _running(pid, writer):
            raise RuntimeError(f"{cve}: scripts/prepare_{writer}.py is preparing it ({marker}: " + (
                f"process {pid} is running" if isinstance(pid, int) else "it records no process; remove it once no "
                "preparation of it runs") + ")")
    publish(marker, json.dumps({"started": time.strftime("%Y-%m-%dT%H:%M:%S"), "pid": os.getpid(),
                                "by": f"prepare_{writer}"}))


def require_published(root: Path, cve: str) -> None:
    """Refuse CVE's records while either writer's preparation is in progress or was interrupted: its trees may be new
    while its database manifest is still the previous one. The switch decision and the scorer check this first."""
    for writer in PREPARERS:
        if (marker := preparing(root, cve, writer)).exists():
            raise RuntimeError(f"{cve}: preparation in progress or interrupted ({marker}); finish "
                               f"scripts/prepare_{writer}.py before using its records")


def database_programs(dbs: Path) -> dict[str, str]:
    """Challenge id -> the digest of the tree its database was built from, from a <CVE>.dbs.jsonl and the databases'
    own records: what a review that saw those databases' programs reviewed."""
    out = {}
    for line in dbs.read_text().splitlines() if dbs.exists() else []:
        r = json.loads(line)
        record = Path(r["db"]).parent / "LWT_DB.json" if r.get("db") else None
        if record and record.is_file():
            out[r["challenge_id"]] = json.loads(record.read_text())["spec"]["source_digest"]
    return out


def record_reviewed_programs(reviewed: Path, programs: dict[str, str]) -> int:
    """Before any tree is replaced: give each row of REVIEWED that names no program the one PROGRAMS gives it (the
    digest its database was built from, database_programs). A row without one keeps no program, so its decision cannot
    carry over (review TP-006). Published whole; returns how many rows were given a program."""
    if not reviewed.exists():
        return 0
    with reviewed.open(newline="") as f:
        rows = list(csv.DictReader(f))
    given = 0
    for r in rows:
        if not r.get("program") and programs.get(r["challenge_id"]):
            r["program"] = programs[r["challenge_id"]]
            given += 1
    publish(reviewed, _labels_csv(rows))
    return given


def keep_reviewed(candidates: Path, reviewed: Path) -> tuple[int, int]:
    """Publish REVIEWED, the curated labels file, from regenerated CANDIDATES (write_records): a row keeps its review
    decision only if its label content and its program are those the decision was made on (record_reviewed_programs),
    and is pending otherwise (review TP-006). Rows no longer generated are dropped. Returns (kept, pending)."""
    with candidates.open(newline="") as f:
        rows = list(csv.DictReader(f))
    old = {}
    if reviewed.exists():
        with reviewed.open(newline="") as f:
            old = {r["challenge_id"]: r for r in csv.DictReader(f)}
    kept = 0
    for r in rows:
        o = old.get(r["challenge_id"])
        if (o and o["label_status"] != "pending" and r["program"] and o.get("program") == r["program"]
                and all(o[k] == r[k] for k in LABEL_CONTENT)):
            r["label_status"] = o["label_status"]
            kept += 1
    publish(reviewed, _labels_csv(rows))
    return kept, len(rows) - kept
