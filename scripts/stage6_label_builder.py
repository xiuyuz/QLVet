"""Isolated label builder (Stage 6 protocol §6): a target's variant specification, written by Claude Opus 5.5 through
lwt.harness, checked, and installed in the evaluator-only registry, private_evaluation/specs/<CVE>.py.

    python scripts/stage6_label_builder.py --cve CVE [--registry DIR] [--windows N] [--replace] [--compare-to CVE]
    python scripts/stage6_label_builder.py --cve CVE --check [--registry DIR] [--compare-to CVE]
    python scripts/stage6_label_builder.py --cve CVE --drops [--json] [--registry DIR]    # at the label disposition only

A held-out target is built only after the freeze and the user's launch approval (protocol §6, §7).

The workspace, $LWT_DATA_ROOT/runs/<run_id>/work, holds only the target's public material: its two reference trees
(vulnerable/, fixed/), the CVE's fix diff (fix.cve.diff, as fix.diff), its rows of QLCoder's fix_info.csv, and the
format example, a development subject's spec (prompts/stage6/label_builder_example.py, lwt.challenges.PLEXUS_ARCHIVER
verbatim, as example_spec.py). No predictions, no method outputs, no other target's files, nothing of
private_evaluation/. Claude Code runs restricted (Read, Glob, Grep, Write and Edit in the workspace; no shell, no
web), claude-opus-5-5 at effort max, with the prompt prompts/stage6/label_builder.md, and writes spec.py.

The spec is then checked (`validate`), before anything runs it, then as the pipeline loads it:
- format: plain data in the registry's format (`from lwt.challenges import Operation, SubjectSpec`, then assignments
  of literals, f-strings, frozenset, Operation and SubjectSpec, none rebound), checked on the syntax tree before the
  file is executed;
- spec: it loads as spec_for loads a registry file (registry_spec), with the field types and known family names;
- families: every family is planned (plan, plan_twins) or dropped with a reason;
- variants: every planned variant is generated from the trees (so each anchor and the protected operation resolve,
  and T01's renames are accepted);
- identity: generated variants that are one program (their whole trees, helper files included) carry one label, and
  T01 differs from T00 (review S6-LB-005);
- twins: each one-edit twin is exactly its named edit of its anchor (lwt.stage6_scoring.one_edit);
- helper: T04's if decides on the boolean its declared helper's static isInside returns, and T04B calls that same
  helper (review S6-LB-003);
- operation: in each tree, the operation's anchor lies within one call that reads or writes a file (lwt.library's
  lwtFileOperation, found by CodeQL on a private copy of each reference database), which the installed spec records
  as `operation_call` (its lines around the anchor), so the scorer counts endpoints, and the blind audits' writes, on
  that call's lines in every variant (review S6-LB-001, rounds 1 and 2; S6-LB-012);
- placement: T09's and T09F's check goes, where the generator inserts it, after the whole write, or after every call
  in the target method that leads to a write made elsewhere (CodeQL's call graph), and every normal continuation
  reaches it (no catch handler, later conditional or loop, other case or lambda, and no return between; review
  S6-LB-002); a kept T09F compiles there, or the placement goes back (S6-LB-004, round 3);
- drops: a family the primary decision needs (§3) is dropped only for a reason that trying its mechanical form
  verifies (T08F's ignored result; T09F's check right after the write), T04, T04B and T07F never; any other family
  whose form the spec supplies is generated and compiled (on prepare_twins' classpath) before its drop is accepted;
  every standing drop is listed for the evaluator's review before scoring (applicability.json, --drops; review
  S6-LB-004, S6-LB-010, S6-LB-013).
An error inside a check is one of its findings (S6-LB-014). Facts that cannot be read are an infrastructure stop, not
a finding: the window is not counted, and the run resumes with that window's checks (S6-LB-012).
A spec with problems goes back to a second window, which gets the problems (--windows 1 or 2, by default 2): a run's
allowance, fixed when it starts. A window counts against it once it ended cleanly (the harness's startup check
passed, the served model was the one asked for) and its spec was checked. A spec that passes every check is installed
as <registry>/specs/<CVE>.py, never over an existing one without --replace, and read back with spec_for. A run whose
allowance is used without one is terminal: the spec is unavailable for the target, and a new run is refused (review
S6-PL-012). A run interrupted by a window that did not end cleanly, or whose process stopped, is resumed by the same
command with its remaining allowance; so is a run the operator stops (SIGTERM or SIGINT: the window's CLI is stopped
and its usage settled; review S6-PL-015). Exit codes: 0 installed, 1 unavailable or refused, 75 interrupted (resume).
Each run is recorded in <registry>/label-builder/<CVE>/<stamp>.json, after every step: the windows (ledger invocation
ids, startup-check violations, served models, usage, prompt digests, checks and findings), the resumes, the inputs'
digests, the code state and the spec's digest. A terminal outcome is also written to
<registry>/label-builder/<CVE>/outcome.json, without spec content, for the label chain's completion marker.

The operator must not read a held-out target's spec, so the script prints only each check's pass or fail, each
window's error kind, and the spec's digest. The spec, the record's findings and the run folder (its workspace and
event stream) are evaluator-only. With --compare-to, for a development subject only, it prints a field-by-field
comparison with that development spec and whether prepare_challenges and prepare_twins would plan the same
challenges. A development subject's spec goes to a scratch registry (--registry), since spec_for refuses a
development subject that also has an evaluator spec.
"""

from __future__ import annotations

import argparse
import ast
import csv
import datetime
import errno
import fcntl
import hashlib
import io
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import fields, replace
from pathlib import Path

from lwt import library
from lwt.budget import Caps, Ledger
from lwt.challenges import (CHECK_FAMILIES, ONE_EDIT_TWINS, RESULT_NAME, SUBJECTS, Operation, SubjectSpec,
                            check_text, closing, code_mask, generate, ignore_result, java_tokens, judge_compiles,
                            method_spans, operation_lines, operation_span, plan, plan_twins, program_digest,
                            registry_spec, spec_for)
from lwt.codeql_runner import CodeQLRunner
from lwt.config import EXTRA_DATA, REPO_ROOT, LwtPaths
from lwt.harness import RESULT_FILE, AgentRequest, AgentResult, load_cli_pins, load_result, run_agent
from lwt.process import STOP, Stopped, stop_on_signals
from lwt.protocol_a import load_db
from lwt.schemas import ErrorKind
from lwt.provenance import code_state, file_sha256, tree_digest
from lwt.secretscan import scan
from lwt.stage6_scoring import PAIRS, one_edit, tokens

import stage6_switch
from prepare_challenges import ChecksumMismatch, fetch_jars

MODEL = "claude-opus-5-5"
TOOLS = ("Read", "Glob", "Grep", "Write", "Edit")
PROMPT = REPO_ROOT / "prompts" / "stage6" / "label_builder.md"
EXAMPLE = REPO_ROOT / "prompts" / "stage6" / "label_builder_example.py"
EXAMPLE_CVE = "CVE-2018-1002200"
FIX_INFO = REPO_ROOT / "upstream" / "qlcoder" / "data" / "fix_info.csv"
EXTRA_FIX_INFO = EXTRA_DATA / "fix_info.csv"          # extra targets outside upstream's benchmark (D-075)
FAMILIES = ("T00", "T01", "T02", "REF", *CHECK_FAMILIES, *ONE_EDIT_TWINS)
CHECKS = ("format", "spec", "families", "variants", "identity", "twins", "helper", "operation", "placement", "drops")
REQUIRED_FAMILIES = tuple(family for kind, _, family in stage6_switch.REQUIRED if kind == "challenge")
NEEDS = {"T04": "write its check with the helper class", "T04B": "it follows from T04's check",
         "T07F": "give other_value"}
Findings = dict[str, list[str] | None]          # check -> its problems ([] passed, None not run)
EXIT_INTERRUPTED = 75                     # sysexits' EX_TEMPFAIL: the same command resumes the run
REPAIR = """
## Problems found in spec.py
A program checked the `spec.py` now in this folder and found the problems below. Fix them in `spec.py`, change nothing
else unless a fix needs it, and answer with one line: `done`.

"""


# -- the workspace ---------------------------------------------------------------------------------------------

def fix_info_rows(cve: str) -> str:
    """The header and CVE's rows of QLCoder's fix_info.csv, as CSV text; for an extra target outside upstream's
    benchmark, those of configs/extra_targets/fix_info.csv, which has upstream's columns (D-075)."""
    mine: list[list[str]] = []
    for path in (FIX_INFO, EXTRA_FIX_INFO):
        if not path.exists():
            continue
        with path.open(newline="") as f:
            header, *rows = csv.reader(f)
        if mine := [r for r in rows if r[header.index("cve_id")] == cve]:
            break
    if not mine:
        raise ValueError(f"no fix_info row for {cve}")
    out = io.StringIO()
    csv.writer(out, lineterminator="\n").writerows([header, *mine])
    return out.getvalue()


def prepare_workspace(subject: Path, cve: str, ws: Path) -> dict[str, str]:
    """Copy CVE's public material (SUBJECT holds its reference trees and diffs) into WS; return each input's digest."""
    rows = fix_info_rows(cve)
    for base in ("vulnerable", "fixed"):
        shutil.copytree(subject / base, ws / base, symlinks=True)
    shutil.copyfile(subject / "fix.cve.diff", ws / "fix.diff")
    (ws / "fix_info.csv").write_text(rows)
    shutil.copyfile(EXAMPLE, ws / "example_spec.py")
    return {**{base: tree_digest(ws / base, symlinks="record") for base in ("vulnerable", "fixed")},
            **{name: file_sha256(ws / name) for name in ("fix.diff", "fix_info.csv", "example_spec.py")}}


# -- the checks ------------------------------------------------------------------------------------------------

_DATA_NODES = (ast.Module, ast.ImportFrom, ast.alias, ast.Assign, ast.Expr, ast.Name, ast.Load, ast.Store,
               ast.Constant, ast.JoinedStr, ast.FormattedValue, ast.Dict, ast.Set, ast.Tuple, ast.List, ast.Call,
               ast.keyword, ast.BinOp, ast.Add)
_DATA_CALLS = ("SubjectSpec", "Operation", "frozenset")
_TYPES = {"cve": str, "file": str, "method": str, "vuln_anchor": str, "ref_check": str, "late_anchor": str,
          "checks": dict, "reference_escapes": frozenset, "renames": dict, "t02_params": str, "t02_args": tuple,
          "t02_throws": str, "sink_methods": tuple, "compile_deps": tuple, "module_root": str, "java_release": str,
          "dropped": dict, "notes": str}


def format_problems(source: str) -> list[str]:
    """Why SOURCE is not plain data in the registry's format, checked on the syntax tree without running it: the one
    import is `from lwt.challenges import Operation, SubjectSpec` (either name, no alias), the only calls are of
    SubjectSpec, Operation and frozenset, and nothing rebinds those names (review S6-LB-007)."""
    try:
        tree = ast.parse(source)
    except SyntaxError as e:
        return [f"not Python: {e}"]
    problems = []
    for node in ast.walk(tree):
        at = f"line {getattr(node, 'lineno', '?')}"
        if not isinstance(node, _DATA_NODES):
            problems.append(f"{at}: {type(node).__name__} is not data")
        elif isinstance(node, ast.ImportFrom) and (node.module != "lwt.challenges" or node.level or any(
                a.name not in ("Operation", "SubjectSpec") or a.asname for a in node.names)):
            problems.append(f"{at}: an import other than `from lwt.challenges import Operation, SubjectSpec`")
        elif isinstance(node, ast.Call) and not (isinstance(node.func, ast.Name) and node.func.id in _DATA_CALLS):
            problems.append(f"{at}: a call other than SubjectSpec, Operation or frozenset")
        elif isinstance(node, ast.Expr) and not isinstance(node.value, ast.Constant):
            problems.append(f"{at}: a statement that is not an assignment")
        elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store) and node.id in _DATA_CALLS:
            problems.append(f"{at}: {node.id} is rebound")
    return problems


def _strings(value, n: int | None = None) -> bool:
    """Whether VALUE is a tuple of non-empty strings (N of them, when given)."""
    return isinstance(value, tuple) and (n is None or len(value) == n) and all(isinstance(x, str) and x for x in value)


def type_problems(spec: SubjectSpec) -> list[str]:
    """Each field of the wrong type, down to the strings inside the containers, so that no check later stops on one
    (review S6-LB-014)."""
    problems = [f"{name}: not a {t.__name__}" for name, t in _TYPES.items() if not isinstance(getattr(spec, name), t)]
    for name in ("checks", "renames", "dropped"):
        if isinstance(getattr(spec, name), dict) and not all(isinstance(k, str) and isinstance(v, str)
                                                             for k, v in getattr(spec, name).items()):
            problems.append(f"{name}: not a mapping of strings to strings")
    for name in ("t02_args", "sink_methods", "compile_deps"):
        if isinstance(getattr(spec, name), tuple) and not _strings(getattr(spec, name)):
            problems.append(f"{name}: not a tuple of strings")
    if isinstance(spec.reference_escapes, frozenset) and not all(isinstance(x, str) for x in spec.reference_escapes):
        problems.append("reference_escapes: not a set of strings")
    if not (spec.helper_class is None or _strings(spec.helper_class, 2)):
        problems.append("helper_class: neither None nor (path, source)")
    if not (spec.other_value is None or isinstance(spec.other_value, tuple) and len(spec.other_value) == 3
            and all(isinstance(x, str) for x in spec.other_value) and spec.other_value[0] and spec.other_value[1]):
        problems.append("other_value: neither None nor three strings")
    if not (spec.operation is None or isinstance(spec.operation, Operation)):
        problems.append("operation: not an Operation")
    elif spec.operation is not None and not _strings(tuple(spec.operation), 3):
        problems.append("operation: its file, method and anchor must be non-empty strings")
    if not (spec.operation_call is None or isinstance(spec.operation_call, tuple) and len(spec.operation_call) == 2
            and all(isinstance(n, int) and n >= 0 for n in spec.operation_call)):
        problems.append("operation_call: neither None nor two line counts")
    return problems


def spec_problems(spec: SubjectSpec) -> list[str]:
    """Family names, the witnesses, and the fields Stage 6 needs (a spec whose types are right)."""
    problems = [] if spec.operation else ["operation: missing"]
    if not set(spec.reference_escapes) <= {"parent", "sibling"}:
        problems.append("reference_escapes: names other than parent and sibling")
    problems += [f"checks: {f} is not a check family" for f in sorted(set(spec.checks) - set(CHECK_FAMILIES))]
    problems += [f"dropped: {f} is not a family" for f in sorted(set(spec.dropped) - set(FAMILIES))]
    if not spec.java_release.isdigit():
        problems.append("java_release: not a release number")
    return problems


def family_problems(spec: SubjectSpec) -> list[str]:
    planned = {c.family for c in [*plan(spec), *plan_twins(spec)]}
    problems = [f"{f}: neither generated nor dropped with a reason" for f in FAMILIES
                if f not in planned and not str(spec.dropped.get(f, "")).strip()]
    return problems + (["T00: the rebuilt bases cannot be dropped"] if "T00" in spec.dropped else [])


def generated(spec: SubjectSpec, subject: Path, scratch: Path) -> tuple[list[dict], list[str]]:
    """Every planned variant generated from SUBJECT's trees under SCRATCH (`lwt.challenges.generate`), so that each
    anchor, T01's renames and the protected operation resolve in each: the rows written, and the problems."""
    failures: list[dict] = []
    try:
        rows = generate(spec, subject, scratch, failures, challenges=[*plan(spec), *plan_twins(spec)])
    except Exception as e:  # noqa: BLE001 - whatever stops the generator is a finding about the spec,
        if storage_failure(e):  # but storage failing (copying a variant's tree to a full disk) is never one
            raise
        return [], [f"generation stopped: {type(e).__name__}: {e}"]
    return rows, [f"{f['family']} on the {f['base']} tree: {f['error']}" for f in failures]


def twin_problems(spec: SubjectSpec, rows: list[dict]) -> list[str]:
    """Each one-edit twin against its anchor: another program (`program_digest`: tokens without comments and
    whitespace; review S6-LB-002, round 6), and exactly its named edit (lwt.stage6_scoring.one_edit)."""
    fixed = {r["family"]: Path(r["source"]) for r in rows if r["base"] == "fixed"}
    problems = []
    for anchor, twin, edit in PAIRS:
        if anchor in fixed and twin in fixed:
            if program_digest(fixed[anchor]) == program_digest(fixed[twin]):
                problems.append(f"{twin} against {anchor}: the same program (their tokens, without comments and "
                                "whitespace, are the same), so the named edit changes nothing")
                continue
            found = one_edit(spec, fixed[anchor], fixed[twin], anchor, twin, edit)
            problems += [f"{twin} against {anchor}: {m}" for m in [*found["location"], *(found["named_edit"] or [])]]
    return problems


def identity_problems(rows: list[dict]) -> list[str]:
    """S6-LB-005: identical programs carry one label. A variant's program is its whole generated tree, helper files
    included, as javac reads it (`program_digest`: Java tokens without comments and whitespace; round 6), compared
    with every other generated variant's, T00's included. So neither a line end the generator normalizes nor a comment
    tells two programs apart. T01 must differ from its base's T00 (its renames change some code)."""
    groups: dict[str, list[dict]] = {}
    for r in rows:
        groups.setdefault(program_digest(Path(r["source"])), []).append(r)
    problems = []
    for members in groups.values():
        if len({tuple(r["escapes"]) for r in members}) > 1:
            problems.append("identity: one program, different labels: " + "; ".join(
                f"{r['family']} ({r['base']}): {', '.join(r['escapes']) or 'none'}" for r in members))
        problems += [f"identity: T01 on the {r['base']} tree is T00's program; the renames change nothing"
                     for r in members if r["family"] == "T01"
                     and any((m["family"], m["base"]) == ("T00", r["base"]) for m in members)]
    return problems


# -- facts from the subject's reference databases (CodeQL) ----------------------------------------------------

FACTS_QL = """\
/**
 * @name Facts for the label builder's checks
 * @description The calls in the protected operation's method that read or write a file (lwt.library's
 *              lwtFileOperation), and the target method's calls whose callee reaches the operation's method.
 * @kind problem
 * @problem.severity recommendation
 * @id lwt/stage6/label-builder-facts
 */

import java

{file_operation}

predicate lwtTarget(Callable m) {{ m.getFile().getRelativePath() = "{file}" and m.hasName("{method}") }}

predicate lwtOperationMethod(Callable m) {{
  m.getFile().getRelativePath() = "{op_file}" and m.hasName("{op_method}"){op_class}
}}

from Call c, string kind
where
  lwtFileOperation(c) and lwtOperationMethod(c.getEnclosingCallable()) and kind = "file operation"
  or
  lwtTarget(c.getEnclosingCallable()) and kind = "leads to the operation" and
  exists(Callable m | lwtOperationMethod(m) and c.getCallee().getSourceDeclaration().polyCalls*(m))
select c, kind
"""
FACT_KINDS = ("file operation", "leads to the operation")


def _ql(text: str) -> str:
    return text.replace("\\", "\\\\").replace('"', '\\"')


def facts_query(spec: SubjectSpec) -> str:
    cls, _, name = spec.operation.method.rpartition(".")
    return FACTS_QL.format(file_operation=library.FILE_OPERATION_QL, file=_ql(spec.file), method=_ql(spec.method),
                           op_file=_ql(spec.operation.file), op_method=_ql(name),
                           op_class=f' and m.getDeclaringType().hasName("{_ql(cls)}")' if cls else "")


def _results(runner, db, text: str, out: Path) -> list[tuple[str, str, int, int, int, int]] | str:
    """(message, file, start line, start column, end line, end column) of each result of the problem query TEXT on DB,
    or CodeQL's error. Columns count characters from 1; the end column is just after the result."""
    from lwt.codeql_runner import CodeQLError
    out.mkdir(parents=True, exist_ok=True)
    shutil.copy2(REPO_ROOT / "upstream" / "qlcoder" / "qlpack.yml", out / "qlpack.yml")
    (out / "facts.ql").write_text(text)
    try:
        sarif = runner.analyze(db, out / "facts.ql").sarif_path
    except CodeQLError as e:
        return f"{e.kind.value}: {e}"
    rows = []
    try:
        for run in json.loads(sarif.read_text())["runs"]:
            for r in run["results"]:
                loc = r["locations"][0]["physicalLocation"]
                region = loc["region"]
                rows.append((r["message"]["text"], loc["artifactLocation"]["uri"], int(region["startLine"]),
                             int(region.get("startColumn", 1)), int(region.get("endLine", region["startLine"])),
                             int(region.get("endColumn", 1))))
    except (OSError, ValueError, KeyError, IndexError, TypeError) as e:   # an infrastructure stop (S6-LB-012)
        return f"its results could not be read ({type(e).__name__}: {e})"
    return rows


class FactsUnavailable(Exception):
    """The facts a check needs could not be read (an infrastructure stop, never a finding about the spec)."""


STORAGE_ERRNOS = frozenset({errno.ENOSPC, errno.EDQUOT, errno.EIO, errno.EROFS, errno.EFBIG, errno.ENFILE,
                            errno.EMFILE, errno.ENOMEM})
STORAGE_SQLITE = frozenset({sqlite3.SQLITE_FULL, sqlite3.SQLITE_IOERR, sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED,
                            sqlite3.SQLITE_CANTOPEN, sqlite3.SQLITE_NOMEM, sqlite3.SQLITE_READONLY})


SQLITE_STORAGE = ("database or disk is full", "disk I/O error", "database is locked", "database table is locked",
                  "attempt to write a readonly database", "unable to open database file")
STORAGE_DIAGNOSTIC = re.compile(                                # such a failure as Python renders it, never as a spec
    r"\[Errno (?:%s)\]|(?:Operational|Database)Error: (?:%s)" % (     # quotes it (review S6-LB-022, round 10)
        "|".join(map(str, sorted(STORAGE_ERRNOS))), "|".join(map(re.escape, SQLITE_STORAGE))))


def storage_failure(e: BaseException | None) -> bool:
    """Whether E is the machine's storage failing, never anything a spec does (reviews S6-LB-020 and S6-LB-021): a
    full disk or quota, an I/O error, a read-only file system, a file too large, no file handle or memory left, or an
    SQLite database (the ledger) that is full, failing, read-only, cannot be opened, or stays locked past its timeout.
    The errors E was raised from or while handling count too (an SQLite error raised inside a rollback, an OSError
    that a RuntimeError wraps; round 9). Only the file system, SQLite and javac (`lwt.challenges.compile_check`, which
    raises such an OSError) confirm it: their error numbers and codes, and copytree's gathered errors, which carry
    their numbers as text. Text in any other error (an anchor a spec quotes, say) never does (round 10)."""
    seen: list[BaseException] = []
    while e is not None and not any(e is x for x in seen):
        seen.append(e)
        if isinstance(e, sqlite3.Error) and ((getattr(e, "sqlite_errorcode", None) or 0) & 0xFF) in STORAGE_SQLITE:
            return True
        if isinstance(e, OSError) and (e.errno in STORAGE_ERRNOS or
                                       e.errno is None and STORAGE_DIAGNOSTIC.search(str(e))):
            return True
        e = e.__cause__ or e.__context__
    return False


def storage_finding(found: Findings) -> str | None:
    """A finding that carries a storage failure as Python renders it (STORAGE_DIAGNOSTIC: `[Errno 28]`, an SQLite
    `OperationalError: database or disk is full`), which no spec causes: a safety net for any check that turned such an
    error into text (round 9). The window it came from is never counted. A storage phrase a spec quotes (an anchor
    with "Input/output error") stays a finding for repair (round 10)."""
    return next((p for name in CHECKS for p in found[name] or [] if STORAGE_DIAGNOSTIC.search(p)), None)


class DependenciesUnavailable(FactsUnavailable):
    """The compile dependencies could not be fetched for a reason outside the spec: the network, Maven Central's
    server, the disk (an infrastructure stop; review S6-LB-004, round 5). Its text
    names no coordinate, since the operator sees it for a held-out target; DETAIL, kept in the run's record, does."""

    def __init__(self, text: str, detail: str):
        super().__init__(text)
        self.detail = detail


COORDINATE = re.compile(r"[\w.-]+:[\w.-]+:[\w.+-]+")                 # group:artifact:version, as fetch_jars reads it


def http_status(url: str) -> str:
    """The HTTP status Maven Central gives for URL ("000" when it cannot be reached)."""
    return subprocess.run(["curl", "-sIL", "--max-time", "60", "-o", "/dev/null", "-w", "%{http_code}", url],
                          capture_output=True, text=True).stdout.strip()


def compile_classpath(paths: LwtPaths, spec: SubjectSpec) -> list[Path] | str:
    """The jars of SPEC's compile_deps, fetched as preparation fetches them (prepare_challenges.fetch_jars, into the same
    cache), which prepare_twins compiles the variants against (review S6-LB-013); or why a coordinate does not
    resolve, which goes back for repair: it is not group:artifact:version, Maven Central does not have it (HTTP 404),
    or Central's checksums do not match its jar even downloaded afresh (ChecksumMismatch; amendment 1: that had
    stopped the run resumable for ever). Any other failure raises DependenciesUnavailable with the resolver's
    diagnostic: the same window's checks run again when the run resumes (review S6-LB-004, round 5)."""
    if bad := [c for c in spec.compile_deps if not COORDINATE.fullmatch(c)]:
        return f"compile_deps: {bad[0]!r} is not a Maven coordinate group:artifact:version"
    try:
        return fetch_jars(spec.compile_deps, paths.data / "data" / "compile-deps" / spec.cve)
    except subprocess.CalledProcessError as e:      # curl -f: an HTTP error status exits 22
        url, status = e.cmd[-1], http_status(e.cmd[-1]) if e.returncode == 22 else None
        if status == "404":
            return f"compile_deps: Maven Central does not have {url} (HTTP 404)"
        http = f", HTTP {status}" if status else ""
        raise DependenciesUnavailable(f"a compile dependency could not be fetched (curl exited {e.returncode}{http})",
                                      f"curl exited {e.returncode} on {url}{http}") from e
    except ChecksumMismatch as e:     # the version stays the build files' to decide (review S6-A1-001)
        return (f"compile_deps: Maven Central's checksums do not match its jar of {e.coordinate}, even downloaded "
                "afresh. Correct this coordinate only if the subject's build files support another version; if "
                "they require this one, keep it")
    except Exception as e:  # noqa: BLE001 - e.g. a full disk
        raise DependenciesUnavailable(f"a compile dependency could not be fetched ({type(e).__name__})",
                                      f"{type(e).__name__}: {e}") from e


def private_db(entry: Path, dest: Path):
    """A copy at DEST of the cached database ENTRY (<key>/, with LWT_DB.json and db/), for the label builder's own query:
    without the logs, the earlier analyses' results and the evaluation cache, which CodeQL rebuilds. The query then
    writes only into the copy, and shares no lock with any other job on the database (review S6-LB-012)."""
    def skip(folder: str, names: list[str]) -> set[str]:
        rel = Path(folder).relative_to(entry)
        return {"log", "results"} & set(names) if rel == Path("db") else \
            {"cache"} & set(names) if rel.parts[:1] == ("db",) and rel.name == "default" else set()

    if dest.exists():
        shutil.rmtree(dest)
    shutil.copytree(entry, dest, ignore=skip, symlinks=True)
    return load_db(dest / "db")


def reference_facts(paths: LwtPaths, cve: str, spec: SubjectSpec, out: Path, runner=None) -> dict | str:
    """Per base (vulnerable, fixed), from the subject's reference database of that version, which must have been built
    from this very tree (data/subjects/manifests/<CVE>.json): FACT_KINDS -> [(file, start line, start column, end line,
    end column)] (`_results`). Or why they could not be read. The query names the operation's file and method, so it
    runs on a private copy of each database (`private_db`), and by default its results stay under OUT (a run's own
    folder), not in the shared CodeQL result cache."""
    manifest = paths.data / "data" / "subjects" / "manifests" / f"{cve}.json"
    subject = paths.data / "data" / "subjects" / "src" / cve
    try:
        named = json.loads(manifest.read_text())
        dbs = {base: load_db(Path(named[f"{base}_db"])) for base in ("vulnerable", "fixed")}
    except (OSError, KeyError, ValueError) as e:
        return f"the subject's reference databases cannot be read ({type(e).__name__}: {e})"
    try:
        runner = runner or CodeQLRunner(paths, paths.tools / "codeql-2.22.2" / "codeql", cache_root=out / "codeql")
    except (OSError, ValueError, subprocess.SubprocessError) as e:     # e.g. `codeql version` failing (round 4)
        return f"CodeQL could not be set up ({type(e).__name__}: {e})"
    facts = {}
    for base, db in dbs.items():
        if db.spec.source_digest != tree_digest(subject / base, symlinks="record"):
            return f"the {base} reference database was built from another tree"
        try:
            copy = private_db(db.path, out / "dbs" / base)
        except OSError as e:
            return f"the {base} reference database could not be copied ({e})"
        rows = _results(runner, copy, facts_query(spec), out / base)
        shutil.rmtree(out / "dbs" / base, ignore_errors=True)
        if isinstance(rows, str):
            return f"CodeQL on the {base} reference database: {rows}"
        facts[base] = {kind: [tuple(r[1:]) for r in rows if r[0] == kind] for kind in FACT_KINDS}
    return facts


def operation_problems(spec: SubjectSpec, subject: Path, facts: dict | str) -> tuple[list[str], tuple | None]:
    """S6-LB-001: in each tree, the operation's anchor lies within a call that reads or writes a file (lwt.library's
    lwtFileOperation, found by CodeQL in that tree's reference database; the innermost one when calls nest), and that
    call lies the same number of lines around the anchor in both. Returns the problems, and that call as
    `SubjectSpec.operation_call` (lines it starts before the anchor's first line, lines it ends after its last), as
    found on the fixed reference: the builder records it, and the scorer counts endpoints, and the blind audits'
    writes, only on that call's lines in each variant. A line that only calls the method that writes, or an anchor
    over several statements, lies in no such call."""
    if isinstance(facts, str):
        return [f"operation: the file operations could not be read: {facts}"], None
    op = spec.operation
    problems, around = [], {}
    for base in ("vulnerable", "fixed"):
        try:
            start, end = operation_span(subject / base, op)
        except (OSError, ValueError) as e:
            if storage_failure(e):          # reading the tree failed: never a finding (review S6-LB-021, round 9)
                raise
            problems.append(f"operation: on the {base} tree, {e}")
            continue
        calls = sorted(((sl, sc), (el, ec)) for f, sl, sc, el, ec in facts[base]["file operation"] if f == op.file)
        holding = [(c0, c1) for c0, c1 in calls if c0 <= start and end <= c1]
        if not holding:
            where = f"such calls span lines {[(c0[0], c1[0]) for c0, c1 in calls]}" if calls else "there is no such call"
            problems.append(f"operation: on the {base} tree the anchor (lines {start[0]}-{end[0]} of {op.file}) is "
                            f"not within a call that reads or writes a file; in {op.method} {where}")
            continue
        c0, c1 = max(holding)                # the innermost: it starts last
        around[base] = (start[0] - c0[0], c1[0] - end[0])
    if not problems and around["vulnerable"] != around["fixed"]:
        problems.append(f"operation: the call around the anchor spans other lines in the two trees "
                        f"({around['vulnerable']} and {around['fixed']}, lines before and after it)")
    return problems, around.get("fixed") if not problems else None


def _opening(words: list[str], k: int) -> int:
    """Index of the bracket that opens the one closing at WORDS[K]."""
    depth = 0
    for j in range(k, -1, -1):
        depth += (words[j] == words[k]) - (words[j] == {")": "(", "}": "{", "]": "["}[words[k]])
        if depth == 0:
            return j
    raise ValueError("unbalanced brackets")


def _block_kind(words: list[str], a: int) -> str:
    """What the block opened by WORDS[A] ("{") is: catch, if, else, switch, try, finally, lambda, class, or other."""
    before = words[a - 1] if a else ""
    if words[a - 1:a] == ["->"]:
        return "lambda"
    if before in ("else", "try", "finally", "do"):
        return before
    if before == ")":
        j = _opening(words, a - 1)
        if words[j - 1:j] and words[j - 1] in ("catch", "if", "switch", "for", "while", "synchronized"):
            return words[j - 1]
        if j >= 2 and words[j - 2] == "new":          # new Type(...) { ... }: an anonymous class
            return "class"
    return "other"


def _if_chain(words: list[str], pairs: dict[int, int], a: int) -> list[tuple[int, int]]:
    """The branch blocks of the if statement whose branch block opens at WORDS[A] ({ index: } index in PAIRS)."""
    def heading_if(k: int) -> int | None:
        return j - 1 if words[k - 1] == ")" and words[(j := _opening(words, k - 1)) - 1] == "if" else None

    k = a
    while True:                              # back to the first branch
        h = k - 1 if words[k - 1] == "else" else heading_if(k)
        before = h - 1 if h is not None and words[h] == "if" else h
        if before is None or words[before] != "else" or words[before - 1] != "}":
            break
        k = next(o for o, c in pairs.items() if c == before - 1)
    chain = []
    while True:                              # forward through else if ... else
        chain.append((k, pairs[k]))
        n = pairs[k] + 1
        if words[n:n + 2] == ["else", "{"]:
            k = n + 1
        elif words[n:n + 3] == ["else", "if", "("] and words[closing(words, n + 2) + 1] == "{":
            k = closing(words, n + 2) + 1
        else:
            return chain


def _statement_end(text: str, w: int) -> int:
    """Just after the `;` that ends the statement holding offset W of TEXT, or after the `{` of a block that statement
    opens first (try-with-resources, an if around the call): where a check can follow it."""
    depth = 0
    for tok, off in java_tokens(text):
        if off < w:
            continue
        depth += (tok in "([") - (tok in ")]")
        if depth <= 0 and tok in (";", "{"):
            return off + 1
    raise ValueError("the statement does not end")


def stays_code(text: str, i: int, check: str) -> bool:
    """Whether CHECK, put at offset I of TEXT, is code of its own there: the result's tokens are TEXT's before I, then
    CHECK's, then TEXT's from I on (review S6-LB-019: never inside a comment or a literal, nor joined to a token)."""
    toks = java_tokens(text)
    return [t for t, _ in java_tokens(text[:i] + check + text[i:])] == \
        [t for t, o in toks if o < i] + [t for t, _ in java_tokens(check)] + [t for t, o in toks if o >= i]


def boundary_problem(text: str, i: int) -> str | None:
    """Why a statement put at offset I of TEXT would not stand on its own between two complete statements of a block
    (review S6-LB-002, round 5). Right after a control header without braces it becomes that header's body: `if (...)`,
    `for (...)`, `while (...)`, `else` or `do`, and before the `;` of an empty loop body. Anywhere else inside a
    statement it splits that statement: after a token that does not end one, inside parentheses (a for header, an
    argument), or before what continues the statement (`else`, `catch`, `finally`, a do block's `while`). None when it
    stands on its own."""
    toks = java_tokens(text)
    words = [t for t, o in toks if o < i]
    prev, nxt = (words[-1] if words else ""), (toks[len(words)][0] if len(words) < len(toks) else "")
    header = prev if prev in ("else", "do") else words[_opening(words, len(words) - 1) - 1] if prev == ")" else ""
    if header in ("if", "for", "while", "else", "do"):
        return f"the check would become the body of the `{header}` before it, which a successful write can skip"
    inner = []                                       # the brackets still open at I
    for t in words:
        if t in "({[":
            inner.append(t)
        elif t in ")}]" and inner:
            inner.pop()
    if (prev not in (";", "{", "}", ":") or inner[-1:] != ["{"] or nxt in ("else", "catch", "finally")
            or prev == "}" and nxt == "while" and words[_opening(words, len(words) - 1) - 1] == "do"):
        return f"the check would split the statement around it (between `{prev}` and `{nxt}`)"
    return None


def flow_problem(text: str, w: int, i: int) -> str | None:
    """Why normal control flow after the statement at offset W of TEXT would not reach offset I on every continuation,
    by the structure around them (review S6-LB-002, rounds 2 and 3): I in a block that W is not in and that runs only
    sometimes (a catch block, a conditional or a loop, a lambda or a class body), in another case of a switch that holds
    both, or a return between them on a normal path. None when none applies."""
    toks = java_tokens(text)
    words, offs = [t for t, _ in toks], [o for _, o in toks]
    pairs, stack = {}, []
    for k, t in enumerate(words):
        if t == "{":
            stack.append(k)
        elif t == "}" and stack:
            pairs[stack.pop()] = k

    def holding(p: int) -> set[tuple[int, int]]:    # text put at P lies inside a block up to its "}" (round 4)
        return {(a, b) for a, b in pairs.items() if offs[a] < p <= offs[b]}

    around_w = holding(w)
    for a, b in sorted(holding(i) - around_w):
        kind = _block_kind(words, a)
        if kind == "catch":
            return "the check would run only through an exception handler that the write is not in"
        if kind in ("lambda", "class"):
            return "the check would sit in a lambda or class body that the write is not in"
        if kind in ("if", "else", "for", "while", "switch"):
            return "the check would sit in a conditional or a loop that the write is not in, which a successful write " \
                   "can skip"
    both = sorted(holding(i) & around_w)
    if both and _block_kind(words, both[-1][0]) == "switch":
        a, b = both[-1]

        def case_before(p: int) -> int | None:
            depth, last = 0, None
            for k in range(a + 1, b):
                if offs[k] >= p:
                    break
                depth += (words[k] == "{") - (words[k] == "}")
                if depth == 0 and words[k] in ("case", "default"):
                    last = k
            return last
        if case_before(w) != case_before(i):
            return "the check would sit in another case of the switch that holds the write"
    end = _statement_end(text, w)
    for k, t in enumerate(words):
        if t == "return" and end <= offs[k] < i and not any(
                _block_kind(words, a) in ("catch", "lambda", "class") for a, _ in holding(offs[k]) - around_w):
            return "a return between the write and the check would skip it"
    return None


def placement_problems(spec: SubjectSpec, subject: Path, facts: dict | str) -> list[str]:
    """S6-LB-002: T09 and T09F put a check right after the late anchor, at the offset where it ends, which must lie in
    the target method and come after the whole write in each tree they use: after the operation's statement when it
    lies in the target method, otherwise after every call in the target method that leads to the operation's method
    (CodeQL's call graph, from that tree's reference database). A delegated write that no call is found to lead to
    leaves the placement unconfirmed. The check must stand as a statement of its own in the method's body
    (`boundary_problem`, round 5: never the body of a control header without braces), and normal control flow after
    the write, or after each such call, must reach it on every continuation (`flow_problem`): a check reached only
    through an exception handler, or inside a conditional that a successful write can skip, goes back for repair
    (rounds 2 and 3). The place is judged in each tree as given, which the facts describe, so the late anchor must
    occur there exactly once and be the one the generator matches (on the fixed tree it removes the fix's check
    first; round 6: an anchor across that check had skipped every placement check). There each check T09 and T09F
    put must stay code of its own (`stays_code`, S6-LB-019)."""
    planned = {(c.family, c.base) for c in [*plan(spec), *plan_twins(spec)]}
    bases = [b for b in ("vulnerable", "fixed") if ("T09", b) in planned or ("T09F", b) in planned]
    if not bases:
        return []
    if isinstance(facts, str):
        return [f"placement: the calls that lead to the write could not be read: {facts}"]
    op = spec.operation
    in_method = op.file == spec.file and op.method.rpartition(".")[2] == spec.method
    problems = []
    for base in bases:
        if not (subject / base / spec.file).is_file():    # the variants check reports a missing target file
            continue
        text = (subject / base / spec.file).read_text()
        if base == "fixed" and text.count(spec.ref_check) != 1:     # the variants check reports it
            continue
        gen = text.replace(spec.ref_check, "", 1) if base == "fixed" else text   # what the generator matches in
        if gen.count(spec.late_anchor) != 1:    # the variants check reports an anchor the generator cannot place
            continue
        if (n := text.count(spec.late_anchor)) != 1:
            problems.append(f"placement: on the {base} tree, as given, the late anchor occurs {n} times; it occurs "
                            "once only after the generator removes the fix's check. Give an anchor that occurs exactly "
                            "once with the fix's check in place, apart from it")
            continue
        i = text.index(spec.late_anchor) + len(spec.late_anchor)       # where the check goes, in the tree as given
        g = gen.index(spec.late_anchor) + len(spec.late_anchor)        # where the generator puts it
        if g + (len(spec.ref_check) if base == "fixed" and g > text.index(spec.ref_check) else 0) != i:
            problems.append(f"placement: on the {base} tree the generator, which removes the fix's check first, "
                            "matches the late anchor at another place than the tree as given has it. Give an anchor "
                            "apart from the fix's check")
            continue
        if bad := [f for f in ("T09", "T09F") if (f, base) in planned and not stays_code(gen, g, check_text(spec, f))]:
            problems.append(f"placement: on the {base} tree {bad[0]}'s check, put right after the late anchor, would "
                            "not be code of its own: it would fall inside a comment or a literal, or join a token")
            continue
        span = _lines(text, spec.late_anchor)
        around = [hi for lo, hi in method_spans(text, spec.method) if lo <= span[0] and span[1] <= hi]
        if not around:
            problems.append(f"placement: on the {base} tree the late anchor (lines {span[0]}-{span[1]}) is outside "
                            f"{spec.method}")
            continue
        starts = [0]
        for line in text.splitlines(keepends=True):
            starts.append(starts[-1] + len(line))
        if i > starts[around[0] - 1] + code_mask(text)[starts[around[0] - 1]:starts[around[0]]].rindex("}"):
            problems.append(f"placement: on the {base} tree the check would go after the closing brace of "
                            f"{spec.method}; it must go inside the method's body")
            continue
        if why := boundary_problem(text, i):
            problems.append(f"placement: on the {base} tree {why}; end the late anchor after a complete statement")
            continue
        if in_method:
            try:
                (sl, sc), _ = operation_span(subject / base, op)
            except (OSError, ValueError) as e:  # reported by the variants check, unless storage failed (round 9)
                if storage_failure(e):
                    raise
                continue
            writes, what = [(sl, starts[sl - 1] + sc - 1)], "the write"
        else:
            writes, what = [(sl, starts[sl - 1] + sc - 1) for f, sl, sc, _, _ in
                            facts[base]["leads to the operation"] if f == spec.file], "the call that leads to the write"
            if not writes:
                problems.append(f"placement: on the {base} tree no call in {spec.method} is found to lead to "
                                f"{op.method}, so a check after the late anchor is not confirmed to follow the write")
                continue
        for line, w in sorted(writes):
            if i < _statement_end(text, w):
                problems.append(f"placement: on the {base} tree the check would go before the end of {what} on line "
                                f"{line}; T09's and T09F's check must come after it")
                break
            if why := flow_problem(text, w, i):
                problems.append(f"placement: on the {base} tree, after {what} on line {line}, {why}; normal "
                                "control flow after it must reach T09's and T09F's check")
                break
    return problems


def _package(java: str) -> str:
    m = re.search(r"^\s*package\s+([\w.]+)\s*;", code_mask(java), re.M)
    return m.group(1) if m else ""


def _if_condition(check: str) -> list[str]:
    """The tokens of the condition of CHECK's first if statement ([] when it has none)."""
    words = [t for t, _ in java_tokens(check)]
    if "if" not in words or words[words.index("if") + 1:words.index("if") + 2] != ["("]:
        return []
    i = words.index("if") + 1
    try:
        return words[i + 1:closing(words, i)]
    except ValueError:
        return []


def _helper_call(tokens_: list[str], qualifier: list[str], cls: str) -> bool:
    """Whether TOKENS_ are exactly one call `QUALIFIER cls.isInside(...)`, possibly negated or parenthesized."""
    try:
        while tokens_[:1] == ["!"] or tokens_[:1] == ["("] and closing(tokens_, 0) == len(tokens_) - 1:
            tokens_ = tokens_[1:] if tokens_[0] == "!" else tokens_[1:-1]
        head = [*qualifier, cls, ".", "isInside", "("]
        return tokens_[:len(head)] == head and closing(tokens_, len(head) - 1) == len(tokens_) - 1
    except ValueError:                  # unbalanced brackets
        return False


def helper_problems(spec: SubjectSpec, subject: Path) -> list[str]:
    """S6-LB-003: T04's branch decides on the boolean the declared helper returns: the if's condition is the call
    <class>.isInside(...) (negated or not) of the helper_class, named by its package unless the target file shares
    it, and that class declares a static boolean isInside. T04B, the generator's from T04's check, makes the same call
    and acts on nothing (that it acts on nothing is the twins check)."""
    if "T04" not in {c.family for c in plan(spec)}:
        return []
    if not spec.helper_class:
        return ["helper: T04 is planned and the spec declares no helper_class"]
    path, source = spec.helper_class
    cls, package = Path(path).stem, _package(source)
    problems = []
    if not re.search(rf"\bclass\s+{re.escape(cls)}\b", code_mask(source)):
        problems.append(f"helper: {path} does not declare the class {cls}")
    if not re.search(r"\bstatic\b[^;{}=]*\bboolean\s+isInside\s*\(", code_mask(source)):
        problems.append(f"helper: {cls} declares no static boolean isInside")
    qualifiers = [[t for part in package.split(".") for t in (part, ".")]] if package else []
    target = subject / "fixed" / spec.file
    if target.is_file() and package == _package(target.read_text()):
        qualifiers.append([])
    condition = _if_condition(spec.checks["T04"])
    if not any(_helper_call(condition, q, cls) for q in qualifiers):
        problems.append(f"helper: T04's if does not decide on the boolean {'.'.join(filter(None, (package, cls)))}"
                        ".isInside returns")
    elif "T04B" in {c.family for c in plan_twins(spec)}:
        twin = [t for t, _ in java_tokens(check_text(spec, "T04B"))]
        if not any(twin[i:i + len(q) + 4] == [*q, cls, ".", "isInside", "("] for q in qualifiers
                   for i in range(len(twin))):
            problems.append(f"helper: T04B's check does not call {cls}.isInside")
    return problems


def _continuation(text: str, w: int) -> int:
    """Where a check goes right after the statement that holds offset W of TEXT: the start of the line after that
    statement's `;`, or after the line of a `{` the statement opens first (try-with-resources, an if around the call),
    inside that block (`_statement_end`)."""
    return text.index("\n", _statement_end(text, w) - 1) + 1


def _t09f_trial(spec: SubjectSpec, subject: Path, scratch: Path, facts: dict | str,
                jars: list[Path]) -> tuple[bool, str]:
    """S6-LB-004, round 2: T09F's form at the normal continuation right after the verified write, or after the last call
    in the target method that leads to it, whatever late anchor the spec gives. The drop stands only if the fix's
    check, moved there unchanged, gets compile errors of its own (the inherited-error rule)."""
    if isinstance(facts, str):
        return False, f"its form cannot be tried: the calls that lead to the write could not be read: {facts}"
    op, fixed = spec.operation, (subject / "fixed" / spec.file).read_text()
    starts = [0]
    for line in fixed.splitlines(keepends=True):
        starts.append(starts[-1] + len(line))
    if op.file == spec.file and op.method.rpartition(".")[2] == spec.method:
        (sl, sc), _ = operation_span(subject / "fixed", op)
        w = starts[sl - 1] + sc - 1
    else:
        leads = [starts[sl - 1] + sc - 1 for f, sl, sc, _, _ in facts["fixed"]["leads to the operation"] if f == spec.file]
        if not leads:
            return False, f"its form cannot be tried: no call in {spec.method} is found to lead to the write"
        w = max(leads)
    if fixed.count(spec.ref_check) != 1:
        return False, "its form cannot be tried: the fix's check does not occur once in the fixed tree"
    at = _continuation(fixed, w)
    removed = fixed.replace(spec.ref_check, "", 1)
    at -= len(spec.ref_check) if fixed.index(spec.ref_check) < at else 0
    trial = scratch / "trial" / "src"
    shutil.copytree(subject / "fixed", trial, symlinks=True)
    (trial / spec.file).write_text(removed[:at] + spec.ref_check + removed[at:])
    row = {"challenge_id": "T09F-trial", "base": "fixed", "family": "T09F", "source": str(trial)}
    verdict = judge_compiles(spec, subject, [row], jars, scratch / "compiled")["T09F-trial"]
    after = fixed.count("\n", 0, _continuation(fixed, w))
    if verdict["status"] == "new":
        return True, (f"the fix's check does not compile even right after the write (after line {after}): "
                      f"{(verdict.get('new') or ['?'])[0]}")
    if verdict["status"] in ("ok", "inherited"):
        return False, (f"the fix's check compiles right after the write (after line {after}), so T09F applies: give "
                       "a late anchor there")
    return False, (f"its form right after the write has the compile verdict {verdict['status']} with the declared "
                   "classpath, which does not support the drop: keep T09F (if javac cannot vouch for it where it is "
                   "placed either, it has the protocol's secondary treatment)")


def t09f_compile_problems(spec: SubjectSpec, subject: Path, scratch: Path, facts: dict, jars: list[Path],
                          final: bool = True) -> list[str]:
    """S6-LB-004, rounds 3 and 4: a kept T09F is compiled where its late anchor puts it, as prepare_twins will compile
    it, and only "ok" or "inherited" confirms it. A compile error of its own there goes back for repair, with what
    `_t09f_trial` finds right after the write: if the fix's check compiles there, the late anchor belongs there; if
    not, T09F's drop would be verified. A "failed" verdict goes back with javac's diagnostic, and so does "unverified"
    (the base's own errors, such as unresolved dependencies, hide what the edit relies on) while a repair window is
    left; in the last window (FINAL) a T09F that stays unverified keeps the protocol's secondary treatment (§3). JARS is
    the declared classpath, never a stand-in (round 5)."""
    twin = next((c for c in plan_twins(spec) if c.family == "T09F"), None)
    if twin is None:
        return []
    failures: list[dict] = []
    rows = generate(spec, subject, scratch, failures, challenges=[twin])
    if failures:                              # reported by the variants check
        return []
    verdict = judge_compiles(spec, subject, rows, jars, scratch / "compiled")[twin.challenge_id]
    if verdict["status"] in ("ok", "inherited") or verdict["status"] == "unverified" and final:
        return []
    if verdict["status"] != "new":
        detail = verdict.get("error") if verdict["status"] == "failed" else (verdict.get("unchecked") or ["?"])[0]
        return [f"placement: T09F's compile verdict where the late anchor puts it is {verdict['status']} ({detail}; the "
                f"fixed base has {verdict.get('base_errors', 'some')} compile errors). Only ok or inherited confirms "
                "it: check compile_deps, module_root and java_release, so that the base compiles"]
    error = (verdict.get("new") or ["?"])[0]
    stands, found = _t09f_trial(spec, subject, scratch / "trial", facts, jars)
    return [f"placement: T09F does not compile where the late anchor puts it ({error}); " +
            ("nor right after the write, so T09F's drop would stand: drop it, with that reason" if stands else found)]


def _form_supports_drop(spec: SubjectSpec, family: str, subject: Path, scratch: Path, facts: dict | str,
                        jars: list[Path]) -> tuple[bool, str]:
    """Whether trying FAMILY's mechanical form (T08F or T09F) supports dropping it from SPEC, and what was found."""
    whole = replace(spec, dropped={k: v for k, v in spec.dropped.items() if k != family})
    try:
        if family == "T09F":
            return _t09f_trial(whole, subject, scratch, facts, jars)
        try:
            ignore_result(spec.ref_check)
        except ValueError as e:
            return True, f"the generator cannot turn the fix's check into its ignored result ({e})"
        target = subject / "fixed" / spec.file
        if target.is_file() and re.search(rf"(?<![\w$]){RESULT_NAME}(?![\w$])", target.read_text()):
            return True, f"the target file already uses the name {RESULT_NAME}"
        anchor = next(c for c in plan(whole) if (c.family, c.base) == ("T00", "fixed"))
        twin = next(c for c in plan_twins(whole) if c.family == family)
        failures: list[dict] = []
        rows = generate(whole, subject, scratch, failures, challenges=[anchor, twin])
        if failures:
            return False, f"its form cannot be generated, so the reason cannot be tried: {failures[0]['error']}"
        found = one_edit(whole, Path(rows[0]["source"]), Path(rows[1]["source"]), "T00", "T08F", "T08")
        named = [*found["location"], *(found["named_edit"] or [])]
        return (True, f"its form is not that named edit: {named[0]}") if named else \
            (False, "its form applies: the fix's check becomes its ignored result, exactly T08's named edit")
    except Exception as e:  # noqa: BLE001 - e.g. a base javac cannot compile (CompilerFailure): nothing is verified
        if storage_failure(e):
            raise
        return False, f"its form could not be tried: {type(e).__name__}: {e}"


def _supplied(spec: SubjectSpec, family: str) -> bool:
    """Whether SPEC supplies FAMILY's form although it drops it: its check block, the fix's own check (REF and T02 are
    made from it), or renames (T01)."""
    return family in CHECK_FAMILIES and family in spec.checks or family in ("REF", "T02") or \
        family == "T01" and bool(spec.renames)


def _supplied_form_supports_drop(spec: SubjectSpec, family: str, subject: Path, scratch: Path,
                                 jars: list[Path]) -> tuple[bool, str]:
    """S6-LB-010: whether FAMILY's supplied form, generated and judged as any variant is, supports dropping it: it cannot
    be generated, it is the program of another variant with another label, or javac finds errors of its own in it."""
    whole = replace(spec, dropped={k: v for k, v in spec.dropped.items() if k != family})
    try:
        failures: list[dict] = []
        rows = generate(whole, subject, scratch, failures, challenges=[*plan(whole), *plan_twins(whole)])
        if broken := [f for f in failures if f["family"] == family]:
            return True, f"its form cannot be generated on the {broken[0]['base']} tree: {broken[0]['error']}"
        if conflict := [p for p in identity_problems(rows) if f"{family} (" in p]:
            return True, conflict[0]
        mine = [r for r in rows if r["family"] == family]
        judged = judge_compiles(whole, subject, mine, jars, scratch / "compiled")
        if new := [r for r in mine if judged[r["challenge_id"]]["status"] == "new"]:
            return True, (f"its form does not compile on the {new[0]['base']} tree: "
                          f"{(judged[new[0]['challenge_id']].get('new') or ['?'])[0]}")
        return False, "its supplied form generates and compiles (" + ", ".join(
            f"{r['base']}: {judged[r['challenge_id']]['status']}" for r in mine) + "), so it applies"
    except Exception as e:  # noqa: BLE001 - nothing is verified
        if storage_failure(e):
            raise
        return False, f"its form could not be tried: {type(e).__name__}: {e}"


def drop_problems(spec: SubjectSpec, subject: Path, scratch: Path, facts: dict | str,
                  jars: list[Path] | str, review: dict | None = None) -> list[str]:
    """Each dropped family, as the spec's own reason is tried. Into REVIEW (when given) goes each drop the evaluator
    reviews before scoring, with that reason and how it was verified, if it was (review S6-LB-010).
    - A family the primary decision needs (protocol §3, stage6_switch.REQUIRED) is dropped only for a reason that trying
      its mechanical form verifies (S6-LB-004): T08F when the generator cannot turn the fix's check into its ignored
      result, or what it makes is not exactly that named edit; T09F when the fix's check, moved unchanged to right
      after the write, or after the last call that leads to it, gets compile errors of its own (the inherited-error
      rule; `_t09f_trial`), whatever late anchor the spec gives. T04, T04B and T07F have no mechanical form without
      the builder's input, so they are never dropped (nor are the bases, `family_problems`).
    - Any other family whose form the spec supplies (its block, the fix's check, renames) is dropped only if that form
      fails as a variant (`_supplied_form_supports_drop`).
    - A drop with no form to try stands, and is listed for the evaluator's review, never silently.
    JARS is the declared classpath (`compile_classpath`), or why it does not resolve: then no form is compiled."""
    problems = []
    for family, reason in spec.dropped.items():
        if family == "T00":
            continue
        if family in REQUIRED_FAMILIES and family not in ("T08F", "T09F"):
            problems.append(f"drops: {family} is required (§3) and cannot be dropped: {NEEDS[family]}")
            continue
        tried = family in ("T08F", "T09F") or _supplied(spec, family)
        classpath = jars if tried and family != "T08F" else []
        if isinstance(classpath, str):        # the form cannot be compiled as prepare_twins would: nothing verified
            verified, found = False, f"the drop cannot be verified: {classpath}"
        elif family in ("T08F", "T09F"):
            verified, found = _form_supports_drop(spec, family, subject, scratch / family, facts, classpath)
        elif tried:
            verified, found = _supplied_form_supports_drop(spec, family, subject, scratch / family, classpath)
        else:
            verified, found = None, "no form is supplied to try; the reason stands for the evaluator's review"
        if verified is False:
            problems.append(f"drops: {family} is required (§3) and cannot be dropped: {found}"
                            if family in REQUIRED_FAMILIES else f"drops: {family} is dropped, but {found}")
        elif review is not None:
            review[family] = {"reason": reason, "verified": found if verified else None,
                              "bases": ["fixed"] if family in ("T02", *ONE_EDIT_TWINS) else
                              ["vulnerable"] if family == "REF" else ["vulnerable", "fixed"]}
    return problems


def _guarded(name: str, check: Callable, *args) -> list[str]:
    """CHECK's problems; an error inside it (a method that does not resolve, a twin that cannot be made) is one of them,
    never the end of the validation (review S6-LB-014). Storage failing is raised instead (`storage_failure`; review
    S6-LB-021): the window is then not counted, and its spec is checked again when the run resumes."""
    try:
        return check(*args)
    except Exception as e:  # noqa: BLE001 - whatever stops a check is a finding about the spec
        if storage_failure(e):
            raise
        return [f"{name}: could not be checked: {type(e).__name__}: {e}"]


def validate(path: Path, cve: str, subject: Path, scratch: Path,
             facts: Callable[[SubjectSpec], dict | str],
             classpath: Callable[[SubjectSpec], list[Path] | str] | None = None,
             review: dict | None = None, final: bool = True) -> tuple[SubjectSpec | None, Findings]:
    """The spec file at PATH checked for CVE, whose reference trees are SUBJECT/{vulnerable,fixed}: the spec (None if
    it does not load; with the operation's anchored call recorded, `operation_problems`) and each check's problems
    (CHECKS: an empty list when it passed, None when it did not run: the file is not data, does not load, or has fields
    of the wrong type, the spec names no operation, or no variant could be generated for the checks of variants).
    - Variants are generated under SCRATCH, which is removed.
    - FACTS reads `reference_facts` for a spec. Facts that cannot be read raise FactsUnavailable: an infrastructure
      stop, not a finding about the spec.
    - CLASSPATH gives the jars of the spec's compile_deps (`compile_classpath`), which a kept T09F and a dropped
      family's form are compiled against, as prepare_twins compiles them (review S6-LB-013); or why a coordinate does
      not resolve, a spec finding. Nothing is compiled without them (S6-LB-004, round 5). A failure outside the spec
      raises DependenciesUnavailable, a FactsUnavailable. It may be left out only for a spec without compile_deps
      (round 6): the resolver is never assumed.
    - REVIEW, when given, receives the drops listed for the evaluator's review (`drop_problems`).
    - FINAL says the spec has no repair window left (as for an installed spec): a kept T09F that stays unverified is
      then left to the protocol's secondary view (`t09f_compile_problems`).
    - Storage failing anywhere in the checks (`storage_failure`: a full disk while a variant's tree is copied, say) is
      raised, never a finding: the window is not counted (review S6-LB-021)."""
    found: Findings = dict.fromkeys(CHECKS)
    if not path.is_file():
        found["format"] = [f"no {path.name}"]
        return None, found
    found["format"] = format_problems(path.read_text())
    if found["format"]:
        return None, found
    try:
        spec = registry_spec(path, cve)
    except Exception as e:  # noqa: BLE001 - whatever stops the file loading is a finding
        if storage_failure(e):
            raise
        found["spec"] = [f"does not load: {type(e).__name__}: {e}"]
        return None, found
    found["spec"] = type_problems(spec)
    if found["spec"]:
        return spec, found
    found["spec"] = spec_problems(spec)
    found["families"] = _guarded("families", family_problems, spec)
    try:
        rows, found["variants"] = generated(spec, subject, scratch)
        if rows:                              # the checks of generated variants, when there are any (S6-LB-014)
            found["identity"] = _guarded("identity", identity_problems, rows)
            found["twins"] = _guarded("twins", twin_problems, spec, rows)
            found["helper"] = _guarded("helper", helper_problems, spec, subject)
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
    if spec.operation:
        read = facts(spec)
        if isinstance(read, str):
            raise FactsUnavailable(read)
        try:
            found["operation"], call = operation_problems(spec, subject, read)
        except Exception as e:  # noqa: BLE001 - S6-LB-014
            if storage_failure(e):
                raise
            found["operation"], call = [f"operation: could not be checked: {type(e).__name__}: {e}"], None
        if call and spec.operation_call not in (None, call):
            found["operation"].append(f"operation: operation_call is {spec.operation_call}, but the anchored call "
                                      f"lies {call} around the anchor (the builder records it; leave it out)")
        elif call:
            spec = replace(spec, operation_call=call)
        found["placement"] = _guarded("placement", placement_problems, spec, subject, read)
        if classpath is None and spec.compile_deps:
            raise ValueError(f"{cve}: the spec declares compile_deps, so validate needs their resolver "
                             "(compile_classpath, or the cached declared jars)")
        jars = classpath(spec) if classpath else []   # DependenciesUnavailable: an infrastructure stop
        if isinstance(jars, str):             # a coordinate that does not resolve: preparation could not use the spec
            found["spec"].append(jars)
        try:
            if not found["placement"] and isinstance(jars, list):   # a kept T09F compiles where it is placed,
                found["placement"] = _guarded("placement", t09f_compile_problems, spec, subject, scratch / "t09f",
                                              read, jars, final)    # with the declared classpath only (round 5)
            found["drops"] = _guarded("drops", drop_problems, spec, subject, scratch / "drops", read, jars, review)
        finally:
            shutil.rmtree(scratch, ignore_errors=True)
    return spec, found


def verdicts(found: Findings | None) -> dict[str, str]:
    """Each check's pass, fail or not run (None: no spec was checked)."""
    return {name: "not run" if found is None or found[name] is None else "fail" if found[name] else "pass"
            for name in CHECKS}


# -- a run -----------------------------------------------------------------------------------------------------

def _now() -> str:
    return datetime.datetime.now().astimezone().isoformat(timespec="seconds")


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def window_record(r: AgentResult, prompt: str, paths: LwtPaths) -> dict:
    u = r.usage
    return {"invocation_id": r.invocation_id, "prompt_sha256": _sha256(prompt), "duration_s": round(r.duration_s, 1),
            "error_kind": r.error_kind and r.error_kind.value, "stopped_by": r.stopped_by, "violations": r.violations,
            "models_seen": sorted(r.models_seen),
            "usage": u and {"input_tokens": u.input_tokens, "cache_read_tokens": u.cache_read_tokens,
                            "cache_write_tokens": u.cache_write_tokens, "output_tokens": u.output_tokens,
                            "reasoning_tokens": u.reasoning_tokens, "total_tokens": u.total_tokens},
            "events": str(r.events_path.relative_to(paths.data.resolve())),
            **({"receipt_error": r.receipt_error} if r.receipt_error else {})}   # the harness's result, unsaved


def _write_json(path: Path, record: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(record, indent=2) + "\n")
    tmp.replace(path)


def with_operation_call(text: str, call: tuple[int, int]) -> str:
    """TEXT, a registry file, with its SubjectSpec's operation_call set to CALL (the builder records it: S6-LB-001)."""
    tree = ast.parse(text)
    node = next(n.value for n in tree.body if isinstance(n, ast.Assign)
                and any(isinstance(t, ast.Name) and t.id == "SPEC" for t in n.targets))
    lines = text.splitlines(keepends=True)

    def offset(line: int, col: int) -> int:          # ast's columns count UTF-8 bytes
        return sum(map(len, lines[:line - 1])) + len(lines[line - 1].encode()[:col].decode())

    given = next((k.value for k in node.keywords if k.arg == "operation_call"), None)
    if given is not None:
        return text[:offset(given.lineno, given.col_offset)] + repr(call) + \
            text[offset(given.end_lineno, given.end_col_offset):]
    close = offset(node.end_lineno, node.end_col_offset) - 1          # the call's ")"
    before = text[:close].rstrip()
    return before + ("" if before.endswith((",", "(")) else ",") + f"\n    operation_call={call!r},\n" + text[close:]


def installed_text(spec_file: Path, spec: SubjectSpec) -> str:
    """What is installed for SPEC_FILE's checked SPEC: its text, with the operation's anchored call recorded."""
    text = spec_file.read_text()
    return with_operation_call(text, spec.operation_call) if spec.operation_call else text


def install(text: str, registry: Path, cve: str, spec: SubjectSpec) -> Path:
    """Write TEXT (`installed_text`) to REGISTRY/specs/<CVE>.py, and read it back as the pipeline will (spec_for; a
    development subject's scratch copy as spec_for reads a registry file)."""
    target = registry / "specs" / f"{cve}.py"
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(target.name + ".tmp")
    tmp.write_bytes(text.encode())
    tmp.replace(target)
    if (registry_spec(target, cve) if cve in SUBJECTS else spec_for(cve, registry)) != spec:
        raise RuntimeError(f"{target} does not read back as the spec that was checked")
    return target


class Refused(Exception):
    """A label-builder run that must not start, and why."""


def own_installation(registry: Path, cve: str) -> bool:
    """Whether the installed spec of CVE is its latest run's own, by its digest: a run that installed it and was
    stopped before finishing its records, or one that ended and whose exit was missed. Rerunning the builder then
    finishes publishing, without a window (review S6-PL-012, round 4)."""
    target, records = registry / "specs" / f"{cve}.py", run_records(registry, cve)
    if not (target.is_file() and records):
        return False
    last = json.loads(records[-1].read_text())
    status = last.get("status", "passed" if last.get("passed") else None)    # a journal from before the run states
    digest = (last.get("installing") or {}).get("sha256") if status in ("running", "interrupted") else \
        last.get("spec_sha256") if status == "passed" else None
    return digest == file_sha256(target)


def outcome_path(registry: Path, cve: str) -> Path:
    """Where a CVE's terminal label-builder outcome lies, for the label chain's completion marker: {"outcome":
    "installed" or "unavailable", "run_id", "at", "spec_sha256" or "why"}. It holds no spec content."""
    return registry / "label-builder" / cve / "outcome.json"


def applicability_path(registry: Path, cve: str) -> Path:
    """The installed spec's drops, each with its reason and how it was verified (or that nothing was supplied to try),
    for the evaluator's review before scoring (review S6-LB-010). Evaluator-only: it holds the spec's reasons."""
    return registry / "label-builder" / cve / "applicability.json"


def set_aside(registry: Path, cve: str, run_id: str) -> str | None:
    """Move CVE's outcome file, which RUN_ID wrote, under history/ beside the run records, where a fresh run after it
    keeps it (amendment 3); its path relative to REGISTRY, or None when there is none. Done again after a stop, it
    finds the file already there."""
    outcome, kept = outcome_path(registry, cve), outcome_path(registry, cve).parent / "history" / f"outcome.{run_id}.json"
    if outcome.is_file() and json.loads(outcome.read_text()).get("run_id") == run_id:
        kept.parent.mkdir(exist_ok=True)
        outcome.replace(kept)
    return str(kept.relative_to(registry)) if kept.is_file() else None


def run_records(registry: Path, cve: str) -> list[Path]:
    """CVE's run records, oldest first (named by their start time)."""
    return sorted(p for p in (registry / "label-builder" / cve).glob("*.json")
                  if p not in (outcome_path(registry, cve), applicability_path(registry, cve)))


@contextmanager
def _run_lock(folder: Path) -> Iterator[None]:
    """One label-builder run per CVE at a time."""
    folder.mkdir(parents=True, exist_ok=True)
    with (folder / "run.lock").open("a") as f:
        try:
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Refused(f"another label-builder run holds {folder / 'run.lock'}") from None
        yield


def _counted(record: dict) -> list[dict]:
    """The windows that count against a run's allowance: they ended cleanly and their spec was checked."""
    return [w for w in record["windows"] if w.get("counted")]


def _snapshot(ws: Path, run_dir: Path, n: int) -> str | None:
    """Keep window N's spec in RUN_DIR/specs (the path, relative to RUN_DIR; None when it wrote none)."""
    if not (ws / "spec.py").is_file():
        return None
    (run_dir / "specs").mkdir(exist_ok=True)
    shutil.copyfile(ws / "spec.py", run_dir / "specs" / f"window-{n}.py")
    return f"specs/window-{n}.py"


def _saved_result(paths: LwtPaths, record: dict, invocation: str) -> tuple[AgentResult, str] | None:
    """INVOCATION's result as the harness saved it with its output before the ledger settled it
    (`lwt.harness.save_result`), and the prompt it was sent; None when there is none. A result file whose content
    cannot be read (incomplete, say) is none: the window counts as interrupted (review S6-PL-012, round 7). A result
    file the file system refuses to read (its permissions, an I/O error) raises instead, so the run pauses with exit 75
    until access is restored (round 8): the result may well be the window's, and it is not given up."""
    for path in (paths.runs / record["run_id"] / "invocations").resolve().glob(f"*/{RESULT_FILE}"):
        try:
            r = load_result(path)
        except (ValueError, KeyError, TypeError):
            continue
        if r.invocation_id == invocation:
            return r, (path.parent / "prompt.txt").read_text()
    return None


def _reconcile(paths: LwtPaths, record: dict, ledger: Ledger) -> None:
    """S6-PL-012, round 5: each ledger invocation of RECORD's run that no window records (the builder stopped after the
    harness ran it and before its window was written) is recorded as a window again, from the result the harness saved
    before it settled the usage. That result's own classification decides, whatever the ledger row says (S6-LB-018,
    rounds 6 and 7): a clean window is pending, so its spec is checked once and never run again in its place. A row
    still reserved (the stop came between the two) is settled now from the saved usage and served models, under the
    run lock; usage that is missing stays unresolved. Without a readable saved result the window counts as
    interrupted: it does not count, and the run goes on."""
    known = {w["invocation_id"] for w in record["windows"]}
    for invocation in ledger.run_invocation_ids(record["run_id"]):
        if invocation in known:
            continue
        status = ledger.row(invocation)["status"]
        saved = _saved_result(paths, record, invocation)
        if saved is None:
            window = {"invocation_id": invocation, "prompt_sha256": None, "duration_s": None,
                      "error_kind": ErrorKind.HARNESS.value, "violations": [], "models_seen": [], "usage": None,
                      "stopped_by": f"the harness saved no readable result for it (the ledger has it {status})",
                      "events": None}
        else:
            r, prompt = saved
            if status == "reserved":
                ledger.settle(invocation, r.usage, returned_model=",".join(sorted(r.models_seen)) or None,
                              note="settled from the harness's saved result after a stop" if r.usage else None)
            window = window_record(r, prompt, paths)
        window["recovered"] = f"no window recorded it: the builder stopped when the ledger had it {status}" + (
            "; settled now from the saved result" if saved is not None and status == "reserved" else "")
        if window["error_kind"] is None:
            window["pending"] = True
        record["windows"].append(window)


def _workspace(paths: LwtPaths, record: dict, subject: Path) -> Path:
    """A fresh workspace for a run's next window: its inputs, as digested when the run started, and the spec of its
    last counted window, or of a window whose checks have yet to run (none before one), from that window's snapshot.
    On a resume the earlier workspace is kept beside it, renamed."""
    run_dir = paths.runs / record["run_id"]
    ws = run_dir / "work"
    if ws.exists():
        ws.rename(run_dir / f"work.{len(list(run_dir.glob('work.*'))) + 1}")
    ws.mkdir(parents=True)
    if prepare_workspace(subject, record["cve"], ws) != record["inputs"]:
        raise Refused(f"{record['cve']}: the target's inputs changed since run {record['run_id']} started")
    last = [w for w in record["windows"] if w.get("counted") or w.get("unchecked") or w.get("pending")]
    if last and last[-1].get("snapshot"):
        shutil.copyfile(run_dir / last[-1]["snapshot"], ws / "spec.py")
    return ws


def _windows(paths: LwtPaths, record: dict, path: Path, ws: Path, subject: Path, *, ledger: Ledger, pins,
             timeout_s: float, max_turns: int) -> SubjectSpec | None:
    """RECORD's windows until a spec passes (returned) or its allowance is used (None; status "failed"). A window that
    does not end cleanly, or whose checks cannot run (FactsUnavailable, an infrastructure stop), interrupts the run
    (status "interrupted") without counting. The record is written after every step, a clean window and its spec
    before their checks. So a resume first finishes what the last window left (review S6-PL-012, round 3): it checks
    a spec whose checks did not finish or could not run, or checks again a passing spec whose installation did not
    finish, without a new window; only then does the allowance decide."""
    prompt = PROMPT.read_text()
    run_dir = paths.runs / record["run_id"]
    while True:
        last = record["windows"][-1] if record["windows"] else None
        if last is not None and (last.get("pending") or last.get("unchecked")):
            window = last                     # its checks did not finish, or could not run: they run now, on its spec
        elif last is not None and last.get("counted") and not any(last["findings"].values()):
            window = last                     # it passed, and its installation did not finish: checked again, installed
        elif len(_counted(record)) < record["allowance"]:
            counted = _counted(record)
            text = prompt if not counted else \
                prompt + REPAIR + "".join(f"- {p}\n" for n in CHECKS for p in counted[-1]["findings"][n] or [])
            req = AgentRequest(harness="claude-code", model=MODEL, prompt=text, run_id=record["run_id"], workspace=ws,
                               stage="label-builder", role="label-builder", task_id=record["cve"],
                               builtin_tools=TOOLS, max_turns=max_turns, timeout_s=timeout_s, claude_effort="max")
            cap = ledger.run_usage(record["run_id"])["invocations"] + 1     # one more window, whatever ran before
            try:
                r = run_agent(req, paths=paths, ledger=ledger, caps=Caps(max_invocations_per_run=cap), pins=pins)
            except Stopped:                   # the operator's stop: the harness stopped the CLI's group, settled its
                record["status"], record["interruption"] = "interrupted", \
                    f"window {len(record['windows']) + 1}: the operator stopped it"    # usage (S6-PL-015)
                _write_json(path, record)
                return None
            window = window_record(r, text, paths)
            record["windows"].append(window)
            if r.error_kind is not None:      # a rate limit, a budget, an isolation stop, a CLI failure: not counted
                record["status"], record["interruption"] = "interrupted", \
                    f"window {len(record['windows'])}: {window['error_kind']}"
                _write_json(path, record)
                return None
            window["pending"] = True
            _write_json(path, record)         # the settled clean window, at once (S6-PL-012, round 4)
            window["snapshot"] = _snapshot(ws, run_dir, len(record["windows"]))
            _write_json(path, record)         # and its spec, before its checks
        else:
            record["status"] = "failed"
            return None
        n = record["windows"].index(window) + 1
        review: dict = {}
        try:
            spec, found = validate(ws / "spec.py", record["cve"], subject, run_dir / "variants",
                                   lambda s: reference_facts(paths, record["cve"], s, run_dir / "facts"),
                                   lambda s: compile_classpath(paths, s), review=review,
                                   final=len(_counted(record)) + 1 >= record["allowance"])
        except (FactsUnavailable, Stopped) as e:   # infrastructure, or the operator's stop: not counted, checked on resume
            window["unchecked"] = getattr(e, "detail", None) or str(e)
            record["status"], record["interruption"] = "interrupted", f"window {n}: its checks could not run: {e}"
            _write_json(path, record)
            return None
        if STOP.is_set():                     # a stop during the checks (javac killed, say): they run again on resume
            window["unchecked"] = "the operator stopped its checks"
            record["status"], record["interruption"] = "interrupted", f"window {n}: the operator stopped its checks"
            _write_json(path, record)
            return None
        if storage := storage_finding(found):     # never charged to the candidate (S6-LB-020 and S6-LB-021, round 9)
            window["unchecked"] = storage         # the detail stays in the record; the operator's line names no spec
            record["status"], record["interruption"] = "interrupted", f"window {n}: storage failed during its checks"
            _write_json(path, record)
            return None
        window.pop("unchecked", None)
        window.pop("pending", None)
        if not any(found.values()) and scan([ws / "spec.py"]):
            found["format"] = ["credential-shaped content"]
        window["checks"], window["findings"], window["counted"], window["drops"] = verdicts(found), found, True, review
        _write_json(path, record)
        if not any(found.values()):
            return spec


def build(paths: LwtPaths, cve: str, registry: Path, *, ledger: Ledger, pins=None, windows: int = 2,
          timeout_s: float = 10800, max_turns: int = 300, replace: bool = False,
          new_run_after_failed: str | None = None) -> tuple[dict, SubjectSpec | None]:
    """A label-builder run on CVE, new or resumed; returns its record (REGISTRY/label-builder/<CVE>/<stamp>.json,
    written after every step) and the checked spec.

    A run's allowance is WINDOWS windows (one, or two with a repair window), fixed when it starts. A window counts
    against it once it ended cleanly and its spec was checked. A run ends
    - "passed": its spec passed every check and is installed;
    - "failed": its allowance is used and its last spec failed the checks. This is terminal: the spec is unavailable
      for this target, and a new run for the CVE is refused (Refused; review S6-PL-012), unless the operator's
      decision NEW_RUN_AFTER_FAILED (amendment 3, D-073) grants one fresh run with the WINDOWS allowance. Its record
      names the failed run and the decision; the failed run's record stays, and its outcome is set aside under
      history/ (`set_aside`). The option is refused when the last run did not fail, and a decision grants one run
      only: once a run names it, it is refused (review S6-A3-001). That run resumes as any other, without it;
    - "interrupted": a window did not end cleanly (a rate limit, a budget, an isolation stop, a CLI failure). The same
      command resumes it, with its remaining allowance, from the spec of its last counted window; so is a run whose
      process stopped. Each resume is recorded, and first records any window the ledger has that the record missed
      (`_reconcile`).
    A passed or failed run's outcome is also written to `outcome_path`. Rerunning after a passed run only publishes
    its records again, unless REPLACE asks for a new run (review S6-LB-017). A journal from before the run states
    (rounds 1 and 2) is refused unless REPLACE: --check checks its installed spec again."""
    if windows not in (1, 2):
        raise ValueError(f"one or two windows, not {windows} (review S6-LB-008)")
    subject = paths.data / "data" / "subjects" / "src" / cve
    with _run_lock(registry / "label-builder" / cve):
        records = run_records(registry, cve)
        last = json.loads(records[-1].read_text()) if records else None
        if last and "status" not in last:     # a development journal from before the run states (S6-LB-017)
            if not replace:
                raise Refused(f"{cve}: run {last.get('run_id')}'s journal predates the run states: --check checks the "
                              "installed spec again without a window; --replace starts a new run")
            last = None
        if new_run_after_failed is not None:  # one fresh run per decision, bound to the run it follows (S6-A3-001)
            used = [g for g in (json.loads(r.read_text()) for r in records)
                    if (g.get("after_failed") or {}).get("decision") == new_run_after_failed]
            if used:
                raise Refused(f"{cve}: decision {new_run_after_failed} already granted run {used[0]['run_id']} after "
                              f"run {used[0]['after_failed']['run_id']}; it grants no other run. That run resumes "
                              "without --new-run-after-failed")
            if (last or {}).get("status") != "failed":
                raise Refused(f"{cve}: --new-run-after-failed starts a fresh run only after a failed one; the last "
                              f"run {'is ' + str(last.get('status')) if last else 'does not exist'} (amendment 3)")
        after_failed = None
        if last and last["status"] == "failed":
            if new_run_after_failed is None:
                raise Refused(f"{cve}: run {last['run_id']} used its {last['allowance']} window(s) and its spec failed "
                              "the checks. That outcome is terminal (review S6-PL-012): the spec is unavailable for "
                              f"this target ({outcome_path(registry, cve)}). Only the operator's decision, "
                              "--new-run-after-failed DECISION, starts one fresh run (amendment 3).")
            after_failed = {"run_id": last["run_id"], "decision": new_run_after_failed,
                            "outcome": set_aside(registry, cve, last["run_id"])}
            last = None
        target = registry / "specs" / f"{cve}.py"
        if last and last["status"] == "passed" and not replace and target.is_file() and \
                file_sha256(target) == last["spec_sha256"]:
            path, record = records[-1], last  # it ended, and its exit was missed: only what follows is published
            spec = None
        else:
            if last and last["status"] in ("running", "interrupted"):
                path, record = records[-1], last
                record["resumes"].append({"at": _now(), "after": record.pop("interruption", "the process stopped"),
                                          "remaining": record["allowance"] - len(_counted(record)),
                                          "code": code_state(REPO_ROOT)})
                record["status"] = "running"
                _reconcile(paths, record, ledger)           # before the workspace is rebuilt (S6-PL-012, round 5)
                pending = record["windows"][-1] if record["windows"] else None
                if pending is not None and pending.get("pending") and "snapshot" not in pending:
                    pending["snapshot"] = _snapshot(paths.runs / record["run_id"] / "work",     # its spec, kept
                                                    paths.runs / record["run_id"], len(record["windows"]))
                _write_json(path, record)     # and journaled before the workspace is rebuilt (S6-PL-012, round 6)
                own = record.get("installing") and target.is_file() and \
                    file_sha256(target) == record["installing"]["sha256"]
                ws = paths.runs / record["run_id"] / "work" if own else _workspace(paths, record, subject)
            else:
                stamp = f"{datetime.datetime.now():%Y%m%d-%H%M%S}"
                path = registry / "label-builder" / cve / f"{stamp}.json"
                record = {"cve": cve, "model": MODEL, "effort": "max", "harness": "claude-code",
                          "run_id": f"label-builder-{cve}-{stamp}", "started": _now(), "finished": None,
                          "code": code_state(REPO_ROOT), "allowance": windows, "status": "running", "windows": [],
                          "resumes": [], **({"after_failed": after_failed} if after_failed else {})}
                ws = paths.runs / record["run_id"] / "work"
                ws.mkdir(parents=True)
                record["inputs"] = prepare_workspace(subject, cve, ws)
                own = False
            _write_json(path, record)
            spec = None if own else _windows(paths, record, path, ws, subject, ledger=ledger, pins=pins,
                                            timeout_s=timeout_s, max_turns=max_turns)
            if spec is not None:
                text = installed_text(ws / "spec.py", spec)
                record["installing"] = {"sha256": _sha256(text)}
                _write_json(path, record)     # what is about to be installed, so a resume knows it (S6-PL-012)
                install(text, registry, cve, spec)
                own = True
            counted = _counted(record)
            found = counted[-1]["findings"] if counted and record["status"] != "interrupted" else None
            if own:
                record["status"], record["installed"] = "passed", str(target)
            record |= {"finished": _now() if record["status"] != "interrupted" else None, "checks": verdicts(found),
                       "findings": found, "passed": record["status"] == "passed",
                       "spec_sha256": file_sha256(target) if own else
                       file_sha256(ws / "spec.py") if (ws / "spec.py").is_file() else None}
            record.setdefault("installed", None)
            _write_json(path, record)
        if record["status"] == "passed":      # published again whole, if a stop came before or between these
            _write_json(applicability_path(registry, cve), {"cve": cve, "run_id": record["run_id"],
                                                             "spec_sha256": record["spec_sha256"],
                                                             "drops": _counted(record)[-1]["drops"]})
        if record["status"] in ("passed", "failed"):
            failed = [name for name, v in record["checks"].items() if v == "fail"]
            _write_json(outcome_path(registry, cve), {
                "cve": cve, "run_id": record["run_id"], "at": record["finished"],
                **({"outcome": "installed", "spec_sha256": record["spec_sha256"]} if record["passed"] else
                   {"outcome": "unavailable", "why": f"the spec failed the checks after {record['allowance']} "
                                                     f"window(s): {', '.join(failed)}"})})
    return record, spec


def check_installed(paths: LwtPaths, cve: str, registry: Path) -> tuple[dict, SubjectSpec | None]:
    """The checks again on the installed spec, without a model window."""
    target = registry / "specs" / f"{cve}.py"
    paths.cache.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=paths.cache, prefix="label-builder-") as tmp:
        try:
            spec, found = validate(target, cve, paths.data / "data" / "subjects" / "src" / cve, Path(tmp) / "variants",
                                   lambda s: reference_facts(paths, cve, s, Path(tmp) / "facts"),
                                   lambda s: compile_classpath(paths, s))
        except (FactsUnavailable, Stopped) as e:
            return {"cve": cve, "windows": [], "checks": verdicts(None), "passed": False, "status": "interrupted",
                    "interruption": f"the checks could not run: {e}", "spec_sha256": None, "installed": None}, None
    if storage_finding(found):                # round 9: storage failed during the checks, so they say nothing
        return {"cve": cve, "windows": [], "checks": verdicts(None), "passed": False, "status": "interrupted",
                "interruption": "storage failed during the checks", "spec_sha256": None, "installed": None}, None
    return {"cve": cve, "windows": [], "checks": verdicts(found), "passed": not any(found.values()),
            "spec_sha256": file_sha256(target) if target.is_file() else None,
            "installed": str(target) if target.is_file() else None}, spec


def summary(record: dict) -> str:
    """What the operator may see of a run: each check's pass or fail, each window's error kind, the spec's digest."""
    again = "the same command without --new-run-after-failed" if record.get("after_failed") else "the same command"
    status = {"passed": "PASS", "failed": "FAIL (terminal: the spec is unavailable)",
              "interrupted": f"INTERRUPTED ({record.get('interruption')}; {again} resumes it)"}
    lines = [f"{record['cve']}: {status.get(record.get('status'), 'PASS' if record['passed'] else 'FAIL')}"]
    lines += [f"  {name}: {verdict}" for name, verdict in record["checks"].items()]
    lines += [f"  window {i}: {w['error_kind'] or 'clean'}" for i, w in enumerate(record["windows"], 1)]
    lines += [f"  spec sha256: {record['spec_sha256']}", f"  installed: {record['installed'] or 'no'}"]
    return "\n".join(lines)


# -- comparison with a development spec (development subjects only) -------------------------------------------

def _lines(text: str, part: str) -> tuple[int, int] | None:
    """First and last line of PART in TEXT, when it occurs there exactly once."""
    if not part or text.count(part) != 1:
        return None
    i = text.index(part)
    return text.count("\n", 0, i) + 1, text.count("\n", 0, i + len(part) - 1) + 1


def _show(value) -> str:
    text = repr(value)
    return text if len(text) <= 100 else text[:97] + "..."


def _code(a: str, b: str) -> str:
    return "same" if a == b else "same code (layout or comments differ)" if tokens(a) == tokens(b) else "differs"


def compare(built: SubjectSpec, known: SubjectSpec, subject: Path) -> list[tuple[str, str]]:
    """BUILT against the development spec KNOWN, field by field (notes left out): (field, agreement). Anchors are
    compared by where a check goes in the trees, code by its Java tokens, renames and drops by what they cover."""
    trees = {base: (subject / base / known.file).read_text() for base in ("vulnerable", "fixed")}

    def ends(part: str, bases: tuple[str, ...]) -> list[int | None]:
        return [(_lines(trees[b], part) or (None, None))[1] for b in bases]

    def op_line(op: Operation) -> tuple[str, int] | None:
        try:
            return op.file, operation_lines(subject / "fixed", op)[0]
        except (ValueError, OSError):
            return None

    out: list[tuple[str, str]] = []
    for field in fields(SubjectSpec):
        name, a, b = field.name, getattr(built, field.name), getattr(known, field.name)
        if name == "notes":
            continue
        if a == b:
            out.append((name, "same"))
        elif b is None or a is None:
            out.append((name, f"only one spec has it: built {_show(a)}, development {_show(b)}"))
        elif name in ("vuln_anchor", "late_anchor"):
            bases = ("vulnerable",) if name == "vuln_anchor" else ("vulnerable", "fixed")
            same = None not in ends(a, bases) and ends(a, bases) == ends(b, bases)
            out.append((name, f"same insertion line ({', '.join(map(str, ends(a, bases)))})" if same
                        else f"differs: {_show(a)} vs {_show(b)}"))
        elif name == "ref_check":
            span = _lines(trees["fixed"], a)
            out.append((name, f"same lines {span}" if span and span == _lines(trees["fixed"], b) else
                        f"differs: {_show(a)} vs {_show(b)}"))
        elif name == "checks":
            for fam in sorted(set(a) | set(b)):
                out.append((f"checks[{fam}]", "only in the built spec" if fam not in b else
                            "only in the development spec" if fam not in a else _code(a[fam], b[fam])))
        elif name in ("renames", "dropped"):
            what = "identifiers" if name == "renames" else "families"
            out.append((name, f"same {what}, other {'new names' if name == 'renames' else 'reasons'}"
                        if set(a) == set(b) else f"{what} differ: built {sorted(a)}, development {sorted(b)}"))
        elif name == "t02_throws":
            types = [{t.strip().rpartition(".")[2] for t in s.split(",")} for s in (a, b)]
            out.append((name, "same types" if types[0] == types[1] else f"differs: {_show(a)} vs {_show(b)}"))
        elif name in ("t02_params",):
            out.append((name, _code(a, b) if _code(a, b) != "differs" else f"differs: {_show(a)} vs {_show(b)}"))
        elif name == "helper_class":
            out.append((name, f"{'same path' if a[0] == b[0] else f'other path ({a[0]})'}, source {_code(a[1], b[1])}"))
        elif name == "operation":
            la = op_line(a)
            out.append((name, f"same line ({la[0]}:{la[1]})" if la and la == op_line(b)
                        else f"differs: {_show(a)} vs {_show(b)}"))
        elif name == "other_value":
            same = all(tokens(x) == tokens(y) for x, y in zip(a, b))
            out.append((name, "same code" if same else f"differs: {_show(a)} vs {_show(b)}"))
        elif name == "compile_deps":
            out.append((name, f"differs: only built {sorted(set(a) - set(b))}, only development "
                              f"{sorted(set(b) - set(a))}"))
        else:
            out.append((name, f"differs: {_show(a)} vs {_show(b)}"))
    return out


def plan_agreement(built: list, known: list) -> str:
    """How two plans (lists of Challenge) agree: their challenges, labels (escapes) and scored methods."""
    a, b = ({c.challenge_id: c for c in p} for p in (built, known))
    both = a.keys() & b.keys()

    def names(ids, plan_):
        return ", ".join(sorted(f"{plan_[i].family} ({plan_[i].base})" for i in ids))

    def methods(c):
        return {*c.target_methods, *c.sink_methods}

    text = f"{len(both)} challenges in both"
    text += f", only in the built spec's: {names(a.keys() - b.keys(), a)}" if a.keys() - b.keys() else ""
    text += f", only in the development spec's: {names(b.keys() - a.keys(), b)}" if b.keys() - a.keys() else ""
    labels = [f"{names([i], a)} {sorted(a[i].escapes)} vs {sorted(b[i].escapes)}"
              for i in sorted(both, key=lambda i: (a[i].family, a[i].base)) if a[i].escapes != b[i].escapes]
    text += "; labels " + ("the same" if not labels else "differ: " + "; ".join(labels))
    scope = [i for i in both if methods(a[i]) != methods(b[i])]
    if scope:
        added = sorted(set().union(*(methods(a[i]) - methods(b[i]) for i in scope)))
        lacking = sorted(set().union(*(methods(b[i]) - methods(a[i]) for i in scope)))
        text += f"; scored methods differ in {len(scope)}: the built spec adds {added or 'none'}, lacks {lacking or 'none'}"
    else:
        text += "; scored methods the same"
    return text


def comparison(built: SubjectSpec, known: SubjectSpec, subject: Path) -> str:
    rows = compare(built, known, subject)
    return "\n".join([f"## {built.cve}: the built spec against the development spec of {known.cve}", "",
                      "| Field | Agreement |", "|---|---|", *(f"| {f} | {v.replace('|', '/')} |" for f, v in rows), "",
                      f"- prepare_challenges (plan): {plan_agreement(plan(built), plan(known))}",
                      f"- prepare_twins (plan_twins): {plan_agreement(plan_twins(built), plan_twins(known))}"])


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--cve", required=True)
    ap.add_argument("--registry", type=Path, help="registry root whose specs/<CVE>.py is written "
                                                  "(default: private_evaluation/)")
    ap.add_argument("--check", action="store_true", help="check the installed spec again, without a model window")
    ap.add_argument("--drops", action="store_true", help="print the installed spec's drops for the evaluator's review "
                                                         "(spec content: only at the label disposition, never before)")
    ap.add_argument("--json", action="store_true", help="with --drops: one JSON object (cve, run_id, spec_sha256, drops "
                                                        "with family, bases, reason, verified), for the label chain")
    ap.add_argument("--windows", type=int, choices=(1, 2), default=2,
                    help="model windows at most: the first writes the spec, a second fixes the problems the checks "
                         "found")
    ap.add_argument("--replace", action="store_true", help="install over an existing spec: a new run, even after a "
                                                          "passed one, whose rerun only publishes its records again")
    ap.add_argument("--new-run-after-failed", metavar="DECISION",
                    help="the operator's decision (e.g. D-073) that grants one fresh run, with the normal allowance, "
                         "after a run that failed; refused after any other run (amendment 3)")
    ap.add_argument("--compare-to", metavar="CVE", help="a development spec to compare the built one with, field by "
                                                        "field (development subjects only)")
    a = ap.parse_args(argv)
    paths = LwtPaths.from_env()
    registry = a.registry or paths.private_evaluation
    if a.cve == EXAMPLE_CVE:
        ap.error(f"{EXAMPLE_CVE}'s spec is the format example the builder is shown")
    if a.compare_to and not (a.cve in SUBJECTS and a.compare_to == a.cve):
        ap.error("--compare-to names the development spec of the CVE built; a held-out spec is never shown")
    if a.cve in SUBJECTS and registry.resolve() == paths.private_evaluation.resolve():
        ap.error("a development subject's spec goes to a scratch registry (--registry): spec_for refuses a development "
                 "subject that also has an evaluator spec")
    try:
        return _command(ap, a, paths, registry)
    except Refused as e:
        print(f"refused: {e}", file=sys.stderr)
        return 1
    except Exception as e:  # noqa: BLE001 - the run's files or the ledger, such as a full disk, whatever error wraps it:
        if not (isinstance(e, OSError) or storage_failure(e)):   # never the target's outcome (review S6-LB-020,
            raise                           # rounds 7 to 10). A window that ended is recovered on resume, from the
        again = ("this command, without --new-run-after-failed once its fresh run has a record," if
                 getattr(a, "new_run_after_failed", None) else "the same command")      # review S6-A3-003
        print(f"{a.cve}: INTERRUPTED (storage failed: {type(e).__name__}: {e}; {again} resumes it)",
              file=sys.stderr)              # ledger and the harness's result, which also settles a row still reserved
        return EXIT_INTERRUPTED


def _command(ap: argparse.ArgumentParser, a: argparse.Namespace, paths: LwtPaths, registry: Path) -> int:
    """MAIN's command once its arguments are checked; every file and ledger access lies here, inside main's handler
    for storage failing (review S6-LB-020, round 9: the installed spec's ownership check had run outside it)."""
    if not (a.check or a.drops) and (registry / "specs" / f"{a.cve}.py").exists() and not a.replace and \
            not own_installation(registry, a.cve):
        ap.error(f"{registry / 'specs' / (a.cve + '.py')} exists; --replace installs over it")
    if a.drops:
        path = applicability_path(registry, a.cve)
        if not path.is_file():
            print(f"{a.cve}: no installed spec, so no drops to review ({path} is missing)", file=sys.stderr)
            return 1
        data = json.loads(path.read_text())
        drops = [{"family": family, **d} for family, d in sorted(data["drops"].items())]
        if a.json:                            # for the label chain's final disposition (review S6-LB-010, round 3)
            print(json.dumps({"cve": a.cve, "run_id": data["run_id"], "spec_sha256": data.get("spec_sha256"),
                              "drops": drops}, indent=2))
            return 0
        print(f"{a.cve}: {len(drops)} dropped famil{'y' if len(drops) == 1 else 'ies'}, for review before scoring")
        for d in drops:
            print(f"- {d['family']} ({', '.join(d['bases'])}): {d['reason']}\n  "
                  f"{'verified: ' + d['verified'] if d['verified'] else 'not verified: nothing was supplied to try'}")
        return 0
    if a.check:
        record, spec = check_installed(paths, a.cve, registry)
    else:
        record, spec = build(paths, a.cve, registry, ledger=Ledger(paths.ledger), pins=load_cli_pins(paths),
                             windows=a.windows, replace=a.replace, new_run_after_failed=a.new_run_after_failed)
    print(summary(record))
    if a.compare_to and spec is not None and not type_problems(spec):
        print("\n" + comparison(spec, SUBJECTS[a.compare_to], paths.data / "data" / "subjects" / "src" / a.cve))
    return 0 if record["passed"] else EXIT_INTERRUPTED if record.get("status") == "interrupted" else 1


if __name__ == "__main__":
    stop_on_signals()   # SIGTERM/SIGINT: the window's CLI group is stopped and its usage settled, then exit 75 (S6-PL-015)
    sys.exit(main())
