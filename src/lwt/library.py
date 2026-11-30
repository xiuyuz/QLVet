"""Stage 6's library of conditional protection summaries (docs/STAGE6_PROTOCOL.md §2 Entry and Admission; D-064).

    python -m lwt.library build --cve CVE --fit K [--batch B]       one source CVE's entry for fit K (an attempt)
    python -m lwt.library freeze --fit K [--batch B]                the library fit: admitted entries and LIBRARY.json
    python -m lwt.library report [--batch B]                        reports/stage6/library.md (batch main), from records
    python -m lwt.library scratch --seed-run RUN --factored QUERY --run-id ID      the scratch control (§4)

One attempt per source CVE (the five construction subjects of configs/split.yaml) and fit; fits 1 and 2 are
independent draws from the same seeds. Every agent step is one window of Sonnet 5.5 (Claude Code's default effort)
through lwt.harness, in a refine_run.Target workspace under runs/ that loads public inputs only:

1. **Lift and expand** (`prepare_fixture`, `prepare_contrasts`; lwt.contrast): one lifting window from the CVE diff
   and upstream's fix methods, with up to three source methods they reach that read or write files
   (`reached_methods`, nearest first, about 300 lines at most; lifting prompt v5); the expansion grounds the forms in the patch or refuses the fixture; one database and
   its reach check. A fixture is usable only if it is grounded, its WRONG_VALUE form is applicable (the check's
   binding to the value is always tested), every marked operand is reached, and its protected operation (type,
   member, operand type, read by CodeQL from BASE_FIXED) is an actual call in the source's public fixed code that
   reads or writes a file: in a fix method, or in a source method a fix method reaches through calls
   (`operation_placer`; review S6-L02, round 4 for the file call). The call is accepted by flow from the checked
   value or by the operator's decision on its site (configs/stage6_operation_decisions.yaml; `NOT_COVERED` keeps
   zip4j's accepts to the header name).
   Executed too (protocol §2, decided 22 Nov; `label_gate`): the confined execution label check runs every form,
   and a lift is usable only if execution contradicts no applicable form's label; a form it cannot evaluate is
   dropped as inapplicable (`effective_manifest`), except WRONG_VALUE, which must be evaluated and confirmed. An unusable lift is lifted again once
   (a new window); if that one is unusable too, the attempt ends, decided and rejected at the fixture stage with both
   lifts' reasons (coordinator's decision of 22 Nov). Both lifts are recorded.
2. **Factor** (lwt.stage6.factor): the source's designated Sonnet 5.5 seed (reports/memory/seeds.json), its
   protection logic moved into the slot by the neutral prompt, accepted only as lwt.stage6 accepts it.
3. **Draft** (prompts/stage6/entry.md): from the factored slot, the rule as an entry, `recognizes(c, v, node)` and
   `prerequisites(c, v, node)` in `entry.qll` with its conditions in words in `conditions.txt`; installed with
   lwt.protection.slot_library into the factored query and scored on the fixture's host query.
4. **Repair** (prompts/stage6/repair.md), at most 2 rounds while an applicable form is wrong: the failing applicable
   forms only, each with its name, its code, the expected outcome and the rule's verdict on each marked line; nothing
   about any other form. A revision replaces the current entry if it ran and gets at least as many applicable forms
   right (`write_entry`).
5. **Admit** (mechanical; `a1_check`, `criteria`): A1 the factored query with the entry separates the source's historical pair
   (QLCoder's rule on the public reference pair) and stubbing the slot changes a verdict (lwt.components.removal);
   A2 every applicable break-the-fix form alerts at its marked operation, and so does TWO_SINKS's unchecked copy; A3
   every applicable keep-the-fix form is quiet there, and so is TWO_SINKS's checked use; A4 on the host it completes
   at least one more pair than CodeQL's built-in rule (`BUILTIN_SLOT`, lwt.components.builtin_only) and misses no
   broken use that the built-in rule catches. A diagnostic, not a gate: the entry without its prerequisites
   (`slot_library(conditions=False)`) is scored on the host too, and the forms and marked lines it changes are
   recorded (`conditions_diagnostic`).
6. **Record**: store/entries/<attempt>/ holds the entry's code, its slot library and `summary.json` (conditions; the
   protected operation as (type, member, operand type) for offers, the matching call verified in the source's
   fixed code with its location (`verify_operation`), beside the fixture's own operation (the call whose argument is
   the marked operand) and the check's calls, both read by CodeQL from BASE_FIXED (`describe_fixture`); the
   scorecard against the frozen pair table and the built-in rule's; the gain over the built-in; A1-A4; provenance
   and hashes; tokens), admitted or rejected with its reasons. The full record is
   runs/<RUN>/library_summary.json. store/attempts.jsonl has a row as each attempt starts, one as each of its lifts
   completes, and one as it finishes, so every attempt's tokens are charged, rejected and unfinished ones included,
   and a stop never loses a completed lift (review S6-L03).

A **library fit** (`freeze_fit`) is the fit's admitted entries with LIBRARY.json (hashes, the rejected and missing
sources, the construction cost of every attempt), frozen once and copied to reports/stage6/library/. The store is
$LWT_DATA_ROOT/data/stage6/library/<batch>, outside every agent's reach.

**Scratch** (`scratch`; protocol §4): steps 1, 3 and 4 for a target, from its own public fix (its own lift, contrasts
and host, with the same usability rule and re-lift) and its factored query (lwt.stage6.factor's, which the caller
passes): one draft and two repair rounds, no admission gate, nothing stored in the library; if both lifts are
unusable, the draft is the rule. It reads public inputs only: the CVE diff and upstream's fix methods
(lwt.contrast.lift with public_only), and the public reference pair (refine_run.Target with public_only); never a
SubjectSpec or a variant.

Every window runs without retrieval (review S6-L01): the lift with no MCP server, the factoring, draft and repair
windows (and scratch's) with the CodeQL language server only (refine_run.Target(retrieval=False)). Each window's
startup record is checked against that (`check_startup`), and an offer outside it stops the attempt.

Nothing here names a bug type: the built-in rule is lwt.components' arm, and the prompts name none.
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
import uuid
from collections.abc import Callable, Mapping, Sequence
from datetime import datetime
from pathlib import Path
from typing import Any

import yaml

from lwt import contrast
from lwt.components import PREDICATE, builtin_only, removal
from lwt.config import REPO_ROOT, LwtPaths
from lwt.protection import NONE_SLOT, install, slot_library
from lwt.provenance import code_state, file_sha256, tree_digest
from lwt.qlfiles import pack_root
from lwt.refine_run import Ask, Case, Predict, Target, reset_workspace

ENTRY_PROMPT = REPO_ROOT / "prompts" / "stage6" / "entry.md"
REPAIR_PROMPT = REPO_ROOT / "prompts" / "stage6" / "repair.md"
SEEDS = REPO_ROOT / "reports" / "memory" / "seeds.json"
SPLIT = REPO_ROOT / "configs" / "split.yaml"
REPORT = REPO_ROOT / "reports" / "stage6" / "library.md"         # batch main; another batch B: library-B.md
FITS = REPO_ROOT / "reports" / "stage6" / "library"      # each frozen fit's copy: FITS/<batch>/fit<K>/
BLOCK, MODEL = "sonnet55", "claude-sonnet-5-5"        # the seeds' block: Sonnet 5.5 replication runs (§3)
STAGE, SCRATCH_STAGE, CONDITION = "stage6-library", "stage6-scratch", "S6"
CONSTRUCTION_ROLES, GROUPS = ("development", "library_source"), ("origin_group", "related_group")
ROUNDS = 2                                          # repair rounds (protocol §2 step 4)
LIFTS = 2                                           # a lift and, if it is unusable, one re-lift (22 Nov decision)
BUILTIN_SLOT = builtin_only(NONE_SLOT)              # CodeQL's built-in rule as the slot (lwt.components)
TOKENS = ("input", "cache_read", "cache_write", "output", "reasoning", "total")


def store(paths: LwtPaths, batch: str) -> Path:
    return paths.data / "data" / "stage6" / "library" / batch


def seed_runs() -> dict[str, str]:
    """Each construction subject's designated Sonnet 5.5 seed run (reports/memory/seeds.json)."""
    return json.loads(SEEDS.read_text())["blocks"][BLOCK]["seeds"]


def sources() -> dict[str, dict]:
    """The construction subjects of configs/split.yaml: the library's source CVEs."""
    subjects = yaml.safe_load(SPLIT.read_text())["subjects"]
    return {c: m for c, m in sorted(subjects.items()) if m["role"] in CONSTRUCTION_ROLES}


# -- the entry's form ---------------------------------------------------------------------------------------------

def _signature(name: str) -> re.Pattern:
    """`predicate NAME(T1 a, T2 b, T3 c)`: three parameters, whatever their types (a narrower one still compiles)."""
    return re.compile(rf"\bpredicate\s+{name}\s*\(\s*[\w:]+\s+\w+\s*,\s*[\w:]+\s+\w+\s*,\s*[\w:]+\s+\w+\s*\)")


_IMPORTED = re.compile(r"^\s*(?:private\s+)?import\s+([\w.:]+)", re.M)
_ANY_PREREQUISITES = re.compile(r"^([ \t]*)((?:private\s+)?predicate\s+prerequisites\s*\(\s*[\w:]+\s+(\w+)\s*,\s*"
                                r"[\w:]+\s+(\w+)\s*,\s*[\w:]+\s+(\w+)\s*\)\s*\{\s*any\(\)\s*\})", re.M)


def with_bindingset(code: str) -> str:
    """CODE with `bindingset[c, v, node]` (its own parameter names) added before a `prerequisites` defined as `any()`
    that has none. Such a predicate holds for every combination of its parameters, and CodeQL compiles it only when
    told that its callers bind them; the slot predicate binds all three (lwt.protection.slot_library). Nothing else
    changes; the version records that it was added (integration note from the runners, 22 Nov)."""
    def add(m: re.Match) -> str:
        if re.search(r"bindingset\[[^\]]*\]\s*$", code[:m.start()]):
            return m.group(0)
        return f"{m.group(1)}bindingset[{m.group(3)}, {m.group(4)}, {m.group(5)}]\n{m.group(1)}{m.group(2)}"
    return _ANY_PREREQUISITES.sub(add, code)


def entry_problems(code: str) -> list[str]:
    """Why CODE is not an entry (protocol §2 Entry), none if it is one: it defines `recognizes` and `prerequisites`,
    each with three parameters (c, v, node), and not the slot predicate, which the installer generates; it stands
    alone, importing only CodeQL's own libraries; and it uses none of CodeQL's library sanitizers (the modules of
    semmle.code.java.security)."""
    text = contrast.mask(code)                      # comments and string literals blanked; QL shares Java's syntax
    out = [f"it does not define `predicate {name}(Expr c, Expr v, DataFlow::Node node)`"
           for name in ("recognizes", "prerequisites") if not _signature(name).search(text)]
    if re.search(rf"\b{PREDICATE}\b", text):
        out.append(f"it defines or uses `{PREDICATE}`, which the installer generates")
    for module in _IMPORTED.findall(text):
        if module.startswith("semmle.code.java.security"):
            out.append(f"it imports `{module}`, a module of CodeQL's library sanitizers")
        elif module != "java" and not module.startswith(("semmle.", "codeql.")):
            out.append(f"it imports `{module}`, which is not one of CodeQL's own libraries")
    return out


# -- the fixture's host: scoring, and what the fixture's operation and check are -----------------------------------

DESCRIBE_QL = """\
/**
 * @name Contrast fixture: the protected operation and the check's calls
 * @description The call whose argument is the marked operand (its exact span), as (type, member, operand type); and
 *              each call on the check's lines, outside its reaction's throw.
 * @kind problem
 * @problem.severity recommendation
 * @id lwt/stage6/fixture-describe
 */

import java

string lwtType(Call c) {{
  result = c.(ClassInstanceExpr).getConstructedType().getSourceDeclaration().getName()
  or
  result = c.(MethodCall).getMethod().getDeclaringType().getSourceDeclaration().getName()
}}

string lwtMember(Call c) {{
  c instanceof ClassInstanceExpr and result = "<init>"
  or
  result = c.(MethodCall).getMethod().getName()
}}

from Call c, string what
where
  exists(Expr arg, Location l |
    arg = c.getAnArgument() and
    l = arg.getLocation() and
    l.getFile().getBaseName() = "{file}" and
    l.getStartLine() = {line} and
    l.getStartColumn() = {column} and
    l.getEndColumn() + 1 = {end_column} and
    what = "operation|" + lwtType(c) + "|" + lwtMember(c) + "|" + arg.getType().getErasure().getName()
  )
  or
  c.getFile().getBaseName() = "{file}" and
  c.getLocation().getStartLine() in [{lo} .. {hi}] and
  not c.(Expr).getEnclosingStmt() instanceof ThrowStmt and
  what = "check|" + lwtType(c) + "|" + lwtMember(c)
select c, what
"""


def describe_ql(manifest: Mapping, fixture_text: str) -> str:
    """DESCRIBE_QL for the BASE_FIXED form of MANIFEST, whose lines are the fixture's (markers stripped, lines kept):
    its marked operand (line, column and end column, 1-based and end-exclusive as in SARIF; lwt.contrast), and the
    check's lines between the fixture's CHECK markers."""
    fx = contrast.parse(fixture_text)
    form = next(f for f in contrast.made(manifest) if f["kind"] == "BASE_FIXED")
    sink = form["sinks"][0]
    return DESCRIBE_QL.format(file=form["file"], line=sink["line"], column=sink["column"],
                              end_column=sink["end_column"], lo=fx.check[0] + 2, hi=fx.check[1])


def read_description(messages: Sequence[str]) -> dict:
    """The protected operation and the check's calls from DESCRIBE_QL's messages. One operation is expected (the
    operand is one argument of one call); if several are found the first (sorted) is taken and all are kept."""
    rows = sorted(set(messages))
    ops = [dict(zip(("type", "member", "operand"), m.split("|")[1:])) for m in rows if m.startswith("operation|")]
    calls = [dict(zip(("type", "member"), m.split("|")[1:])) for m in rows if m.startswith("check|")]
    return {"operation": ops[0] if ops else None, "operations": ops, "check_calls": calls,
            "why": None if len(ops) == 1 else f"{len(ops)} operations found for the marked operand"}


def effective_manifest(manifest: Mapping, dropped: Sequence[str]) -> dict:
    """MANIFEST with the forms of DROPPED (ones the label check could not evaluate) made inapplicable and their pairs
    removed: what grading counts. The frozen manifest and host query are untouched."""
    forms = [{**f, "applicable": False, "why": "dropped: the execution label check could not evaluate it"}
             if f.get("kind") in dropped else f for f in manifest["forms"]]
    return {**manifest, "forms": forms,
            "pairs": [x for x in manifest["pairs"] if x["safe"] not in dropped and x["broken"] not in dropped]}


class Host:
    """A fixture's database and frozen host query (lwt.contrast), with QUERY, a factored query, whose slot a library
    replaces before it is scored."""

    def __init__(self, runner, lift_dir: Path, query: Path, dropped: Sequence[str] = ()):
        self.runner, self.query = runner, query
        self.src = lift_dir / "contrast" / "src"
        self.manifest = effective_manifest(json.loads((lift_dir / "contrast" / "manifest.json").read_text()), dropped)
        self.db = contrast._db(runner, self.src)

    def score(self, slot: str, out: Path) -> dict:
        """SLOT installed into the query (lwt.protection.install) and graded on the host: lwt.contrast.score's row,
        with the installed query."""
        installed = install(self.query, slot, out / "installed")
        return {**contrast.score(self.runner, self.db, self.manifest, installed, "both", out / "host"),
                "installed": str(installed)}

    def describe(self, out: Path) -> dict:
        return describe_fixture(self.runner, self.db, self.manifest, out)


def _results(runner, db, text: str, out: Path, name: str) -> list[tuple[str, str, int]] | str:
    """(message, file, line) of each result of query TEXT (a problem query) run on DB from a fresh pack under OUT;
    CodeQL's error if it did not run."""
    from lwt.codeql_runner import CodeQLError
    out.mkdir(parents=True)
    shutil.copy2(REPO_ROOT / "upstream" / "qlcoder" / "qlpack.yml", out / "qlpack.yml")
    (out / name).write_text(text)
    try:
        sarif = runner.analyze(db, out / name).sarif_path
    except CodeQLError as e:
        return f"{e.kind.value}: {e}"
    out_ = []
    for run in json.loads(sarif.read_text())["runs"]:
        for r in run["results"]:
            loc = r["locations"][0]["physicalLocation"]
            out_.append((r["message"]["text"], loc["artifactLocation"]["uri"], int(loc["region"]["startLine"])))
    return out_


def describe_fixture(runner, db, manifest: Mapping, out: Path) -> dict:
    """The fixture's protected operation and the check's calls, read by CodeQL from BASE_FIXED (DESCRIBE_QL)."""
    found = _results(runner, db, describe_ql(manifest, Path(manifest["fixture"]).read_text()), out, "describe.ql")
    if isinstance(found, str):
        return {"operation": None, "operations": [], "check_calls": [], "why": found}
    return read_description([m for m, _, _ in found])


FILE_OPERATION_QL = """\
/** A call that reads or writes a file through the JDK: its streams, readers and writers, Files, File's changes. */
predicate lwtFileOperation(Call call) {
  call.(ClassInstanceExpr).getConstructedType().getSourceDeclaration().hasQualifiedName("java.io",
    ["FileOutputStream", "FileInputStream", "FileWriter", "FileReader", "RandomAccessFile"])
  or
  call.(MethodCall).getMethod().getDeclaringType().getSourceDeclaration().hasQualifiedName("java.nio.file", "Files")
  or
  call.(MethodCall).getMethod().getDeclaringType().getSourceDeclaration().hasQualifiedName("java.io", "File") and
  call.(MethodCall).getMethod().hasName(["mkdir", "mkdirs", "createNewFile", "delete", "renameTo", "setLastModified",
    "setReadable", "setWritable", "setExecutable"])
}"""
"""The calls that count as file operations: the reached methods shown to the lift are those making one, and an offer's
operation must be one (library review S6-L02, round 4: a pathname constructor such as `new File(String)` touches no
file)."""


VERIFY_QL = """\
/**
 * @name The fixture's protected operation in the source's fixed code
 * @description Calls of the operation's member on its type (or a subtype), with an argument of its operand type (or
 *              a subtype), in a fix method or in a source callable that a fix method reaches through calls; each
 *              marked by whether it reads or writes a file.
 * @kind problem
 * @problem.severity recommendation
 * @id lwt/stage6/operation-in-fix
 */

import java
import semmle.code.java.dataflow.DataFlow
import semmle.code.java.dataflow.TaintTracking

predicate lwtFixMethod(Callable m) {{
{fix}
}}

/** `c` is part of an `if` condition (a check), not an operation the check protects. */
predicate lwtInCondition(Call c) {{ exists(IfStmt i | c.(Expr).getParent*() = i.getCondition()) }}

{file_operation}

/** Taint flow, across methods, from the fixture's checked value (a variable of that name read in a fix method) to an
 * argument of a call with the operation's type, member and operand type: the protected operand (S6-L02). */
module LwtCheckedConfig implements DataFlow::ConfigSig {{
  predicate isSource(DataFlow::Node n) {{
    exists(LocalScopeVariable v |
      lwtFixMethod(v.getCallable()) and v.getName() = "{checked}" and n.asExpr() = v.getAnAccess()
    )
  }}

  predicate isSink(DataFlow::Node n) {{ exists(Call c | {callee} and n.asExpr() = c.getAnArgument()) }}
}}

module LwtCheckedFlow = TaintTracking::Global<LwtCheckedConfig>;

predicate lwtCarries(Expr arg) {{ LwtCheckedFlow::flowToExpr(arg) }}

/** A source callable that a fix method reaches through calls, the fix methods included. */
predicate lwtReached(Callable c) {{
  lwtFixMethod(c)
  or
  exists(Callable caller, Call call, Callable target |
    lwtReached(caller) and
    call.getEnclosingCallable() = caller and
    target = call.getCallee().getSourceDeclaration() and
    (c = target or c.(Method).overrides+(target)) and
    c.fromSource()
  )
}}

string lwtType(Call c) {{
  result = c.(ClassInstanceExpr).getConstructedType().getSourceDeclaration().getName()
  or
  result = c.(MethodCall).getMethod().getDeclaringType().getSourceDeclaration().getName()
}}

string lwtMember(Call c) {{
  c instanceof ClassInstanceExpr and result = "<init>"
  or
  result = c.(MethodCall).getMethod().getName()
}}

from Call c, Expr arg, string site, string place, string value, string effect
where
  lwtReached(c.getEnclosingCallable()) and
  {callee} and
  arg = c.getAnArgument() and
  arg.getType().(RefType).getASupertype*().hasName("{operand}") and
  (if lwtFixMethod(c.getEnclosingCallable()) then site = "fix" else site = "reached") and
  (if lwtInCondition(c) then place = "check" else place = "outside") and
  (if lwtCarries(arg) then value = "checked" else value = "other") and
  (if lwtFileOperation(c) then effect = "file" else effect = "other")
select c, lwtType(c) + "|" + lwtMember(c) + "|" + arg.getType().getErasure().getName() + "|" + site + "|" + place +
  "|" + value + "|" + effect
"""


def verify_ql(target_methods: Sequence[str], operation: Mapping, checked: str | None = None) -> str:
    """VERIFY_QL for OPERATION ({type, member, operand}, simple names; lwt.protection.operation_query's matching),
    the fix methods TARGET_METHODS ("path::Class.method", as refine_run's reference cases name them) and CHECKED, the
    fixture's checked variable (None: no match carries it)."""
    from lwt.protection import _NAME
    for k in ("type", "member", "operand"):
        assert _NAME.match(operation[k]) or (k == "member" and operation[k] == "<init>"), operation
    assert checked is None or _NAME.match(checked), checked
    fix = []
    for target in target_methods:
        file, method = target.split("::")
        cls, _, name = method.rpartition(".")
        fix.append(f'  m.getFile().getAbsolutePath().matches("%/{file}") and m.getName() = "{name}"'
                   + (f' and m.getDeclaringType().getName() = "{cls}"' if cls else ""))
    if operation["member"] == "<init>":
        callee = f'c.(ClassInstanceExpr).getConstructedType().getASupertype*().hasName("{operation["type"]}")'
    else:
        callee = (f'c.(MethodCall).getMethod().hasName("{operation["member"]}") and\n  '
                  f'c.(MethodCall).getMethod().getDeclaringType().getASupertype*().hasName("{operation["type"]}")')
    return VERIFY_QL.format(fix="\n  or\n".join(fix) or "  none()", callee=callee, operand=operation["operand"],
                            checked=checked or "", file_operation=FILE_OPERATION_QL)


def verify_operation(runner, case: Case, operation: Mapping, out: Path, checked: str | None = None) -> dict:
    """Whether OPERATION is an actual call in CASE's code (the source's public fixed version): in a fix method, or in a
    source callable a fix method reaches (review S6-L02). Every match with its location, its own (type, member,
    operand type), whether it lies outside the check and its argument carries CHECKED, and whether it reads or writes
    a file (`read_verification`)."""
    found = _results(runner, case.db, verify_ql(case.target_methods, operation, checked), out, "verify.ql")
    if isinstance(found, str):
        return {"found": False, "operation": None, "matches": [], "witness": None, "review": None,
                "why": f"unverified, because the check did not run: {found}"}
    return read_verification(found)


def read_verification(results: Sequence[tuple[str, str, int]]) -> dict:
    """VERIFY_QL's results as matches, each with its location. Only a call that reads or writes a file
    (`lwtFileOperation`) can be the witness, the offer's operation (review S6-L02, round 4): an actual call that
    touches no file, such as the pathname constructor `new File(String)`, is not one, whatever flows into it. The
    witness is the one such call outside the check whose argument carries the checked value (round 2, minor); without
    exactly one, it is the first such call in order (outside the check and carrying the value, then in a fix method,
    then by place), and the choice is marked for an operator's review."""
    rows = set()
    for message, file, line in results:
        t, mb, o, w, place, value, effect = message.split("|")
        rows.add((effect != "file", place != "outside" or value != "checked", w != "fix", file, line, t, mb, o, w, place,
                  value, effect))
    matches = [{"operation": {"type": t, "member": mb, "operand": o}, "where": w, "file": f, "line": ln,
                "outside_check": place == "outside", "carries_checked": value == "checked",
                "file_operation": effect == "file"}
               for _, _, _, f, ln, t, mb, o, w, place, value, effect in sorted(rows)]
    files = [m for m in matches if m["file_operation"]]
    witnesses = [m for m in files if m["outside_check"] and m["carries_checked"]]
    review = None if len(witnesses) == 1 else (
        f"{len(witnesses)} of {len(files)} matching calls that read or write a file lie outside the check with an "
        "argument that carries the checked value: the witness is the first in order; an operator reviews the call sites")
    why = (None if files else
           "an actual call in the fixed code, but not one that reads or writes a file (a JDK file stream, reader or "
           "writer, a Files method, or one of File's changes)" if matches else
           "not an actual call in a fix method or in a source method one reaches of the fixed code")
    return {"found": bool(matches), "operation": files[0]["operation"] if files else None, "matches": matches,
            "witness": files[0] if files else None, "review": review if files else None, "why": why}


DECISIONS = REPO_ROOT / "configs" / "stage6_operation_decisions.yaml"   # the operator's, never written here


def operation_decisions(path: Path = DECISIONS) -> dict:
    """The operator's decisions on operation sites without flow (review S6-L02, round 3), by source CVE: a list of
    {"site": {"file", "line", "callee" ("Type.member"), "operand"}, "decision": "accept" | "reject", "reason"}. None
    recorded (or no file): an empty dict."""
    return ((yaml.safe_load(path.read_text()) if path.exists() else None) or {}).get("decisions") or {}


def site_of(match: Mapping) -> dict:
    """A verified call's site, as the decisions key it."""
    op = match["operation"]
    return {"file": match["file"], "line": int(match["line"]), "callee": f"{op['type']}.{op['member']}",
            "operand": op["operand"]}


def decision_for(decisions: Mapping, cve: str, site: Mapping) -> dict | None:
    """The operator's decision recorded for CVE's SITE, if any."""
    return next((d for d in decisions.get(cve) or [] if {**d["site"], "line": int(d["site"]["line"])} == dict(site)),
                None)


NOT_COVERED = {"CVE-2018-1002202": "newFileName"}
"""Per source, a name that puts a fixture outside the operator's accepting decisions (library review S6-L11, round 4;
the scope comment in DECISIONS): zip4j's accepts hold for extraction under the entry's header name, and a fixture whose
code (comments and literals masked, round 5) names zip4j's replacement name (`newFileName`) models the other case, so
its site counts as undecided. A model of the replacement name under another name is not detected; there the comment is
the rule."""


def operation_placer(paths: LwtPaths, runner, fixed: Case, cve: str | None = None, decisions: Mapping | None = None,
                     require_flow: bool = True) -> Callable[[dict], dict]:
    """Step 1's operation check (review S6-L02) for a usable lift record: the fixture's protected operation, read by
    CodeQL from its BASE_FIXED form, must be an actual call in FIXED (the source's public fixed reference version;
    `verify_operation`) that reads or writes a file (round 4). Otherwise the lift is unusable at stage "operation". The
    chosen call (the witness) is accepted by rule "flow" if CodeQL finds taint flow to its operand from the fixture's
    checked value; otherwise by the operator's decision for CVE's site in DECISIONS ("operator accepted", unless the
    fixture is one NOT_COVERED excludes); a rejected site ("operator rejected") or one without a decision ("no
    decision") is unusable. REQUIRE_FLOW False (scratch, on a target nobody reviews) accepts the verified call by rule
    "verified; flow not required". The record keeps the fixture's reading ("fixture_operation"), the check with every
    matching call ("operation_check"), and the rule applied."""
    def place(rec: dict) -> dict:
        lift_dir = paths.runs / rec["lift_run"]
        manifest = json.loads((lift_dir / "contrast" / "manifest.json").read_text())
        db = contrast._db(runner, lift_dir / "contrast" / "src")
        fx = describe_fixture(runner, db, manifest, lift_dir / "operation" / "describe")
        rec = {**rec, "fixture_operation": fx}
        if fx["operation"] is None:
            return {**rec, "usable": False, "stage": "operation",
                    "why": f"the fixture's protected operation could not be read: {fx['why']}"}
        check = rec["operation_check"] = verify_operation(runner, fixed, fx["operation"], lift_dir / "operation" / "verify",
                                                          manifest.get("checked"))
        witness = check["witness"]
        if witness is None:                  # no such call, or none that reads or writes a file (round 4)
            op = fx["operation"]
            return {**rec, "usable": False, "stage": "operation",
                    "why": f"the fixture's protected operation {op['type']}.{op['member']}({op['operand']}) is "
                           f"{check['why']}"}
        site = site_of(witness)
        if witness["outside_check"] and witness["carries_checked"]:
            return {**rec, "operation_rule": "flow"}
        if not require_flow:
            return {**rec, "operation_rule": "verified; flow not required"}
        decision = decision_for(decisions or {}, cve, site)
        rule = {"accept": "operator accepted", "reject": "operator rejected"}.get((decision or {}).get("decision"),
                                                                                  "no decision")
        name = NOT_COVERED.get(cve)
        uncovered = (rule == "operator accepted" and name is not None and rec.get("fixture") is not None
                     and re.search(rf"\b{name}\b", contrast.mask(Path(rec["fixture"]).read_text())) is not None)
        if uncovered:
            rule = "no decision"
        rec = {**rec, "operation_rule": rule, "operation_decision": decision}
        if rule == "operator accepted":
            return rec
        where = f"{Path(site['file']).name}:{site['line']} {site['callee']}({site['operand']})"
        return {**rec, "usable": False, "stage": "operation",
                "why": (f"the operation's site {where} was rejected by the operator: {decision.get('reason')}"
                        if rule == "operator rejected" else
                        f"no flow from the checked value reaches the operand of {where}, and the operator's acceptance "
                        f"does not cover a fixture that models the replacement name {name} (review S6-L11): the site "
                        "counts as undecided" if uncovered else
                        f"no flow from the checked value reaches the operand of {where}, and no operator decision "
                        "accepts the site")}
    return place


REACHED_QL = """\
/**
 * @name Source methods that a fix method reaches and that read or write files
 * @description Each call to a JDK file API in a source callable a fix method reaches through calls (the fix methods
 *              included), with the callable's distance in calls from a fix method.
 * @kind problem
 * @problem.severity recommendation
 * @id lwt/stage6/reached-file-operations
 */

import java

predicate lwtFixMethod(Callable m) {{
{fix}
}}

predicate lwtReach(Callable c, int d) {{
  lwtFixMethod(c) and d = 0
  or
  exists(Callable caller, Call call, Callable target, int d0 |
    lwtReach(caller, d0) and
    d0 < 8 and
    d = d0 + 1 and
    call.getEnclosingCallable() = caller and
    target = call.getCallee().getSourceDeclaration() and
    (c = target or c.(Method).overrides+(target)) and
    c.fromSource()
  )
}}

{file_operation}

from Call call, Callable c, int d
where
  lwtFileOperation(call) and
  c = call.getEnclosingCallable() and
  d = min(int d0 | lwtReach(c, d0))
select call, c.getDeclaringType().getName() + "|" + c.getName() + "|" + d.toString() + "|" +
  c.getLocation().getStartLine().toString()
"""


def reached_ql(target_methods: Sequence[str]) -> str:
    """REACHED_QL with the fix methods TARGET_METHODS ("path::Class.method")."""
    fix = []
    for target in target_methods:
        file, method = target.split("::")
        cls, _, name = method.rpartition(".")
        fix.append(f'  m.getFile().getAbsolutePath().matches("%/{file}") and m.getName() = "{name}"'
                   + (f' and m.getDeclaringType().getName() = "{cls}"' if cls else ""))
    return REACHED_QL.format(fix="\n  or\n".join(fix) or "  none()", file_operation=FILE_OPERATION_QL)


def reached_sources(results: Sequence[tuple[str, str, int]], root: Path, *, limit: int = 3,
                    max_lines: int = 300) -> list[dict]:
    """The methods to show the lifter, from REACHED_QL's results: each callable a fix method reaches (not a fix method
    itself) that makes a file call, nearest first (then by file and line), its text read from ROOT (the source's
    public fixed tree); at most LIMIT, while their lines total at most MAX_LINES."""
    from lwt.challenges import method_spans
    found: dict[tuple, dict] = {}
    for message, file, line in results:
        cls, name, d, decl = message.split("|")
        if int(d) == 0:
            continue
        key = (int(d), file, int(decl), cls, name)
        found.setdefault(key, {"distance": int(d), "file": file, "class": cls, "method": name, "calls": []})
        found[key]["calls"].append(line)
    out, total = [], 0
    for key in sorted(found):
        m = found[key]
        text = (root / m["file"]).read_text()
        spans = [(lo, hi) for lo, hi in method_spans(text, m["method"], m["class"]) if lo <= key[2] <= hi] or \
            [(lo, hi) for lo, hi in method_spans(text, m["method"], m["class"]) if lo <= min(m["calls"]) <= hi]
        if not spans:
            continue
        lo, hi = spans[0]
        if len(out) == limit or total + (hi - lo + 1) > max_lines:
            continue
        total += hi - lo + 1
        out.append({**m, "calls": sorted(set(m["calls"])), "lines": [lo, hi],
                    "where": f"{m['file']}, {m['class']}.{m['method']}, lines {lo}-{hi}",
                    "text": "\n".join(text.splitlines()[lo - 1:hi])})
    return out


def reached_methods(runner, case: Case, out: Path) -> list[dict]:
    """The methods to show the lifter for CASE (a source's or target's public fixed reference version): REACHED_QL on
    its database, `reached_sources` on its tree. None found, or a query that did not run, adds nothing."""
    found = _results(runner, case.db, reached_ql(case.target_methods), out, "reached.ql")
    return [] if isinstance(found, str) else reached_sources(found, case.source)


def default_reached(paths: LwtPaths, cve: str) -> list[dict]:
    """`reached_methods` on CVE's public fixed reference version (refine_run.public_reference_cases)."""
    from lwt.refine_run import public_reference_cases
    out = paths.runs / "_stage6_reached" / f"{cve}-{_stamp()}-{uuid.uuid4().hex[:6]}"
    return reached_methods(contrast._runner(paths), public_reference_cases(paths, cve)[1], out)


def default_placer(paths: LwtPaths, cve: str) -> Callable[[dict], dict]:
    """`operation_placer` on CVE's public fixed reference version (refine_run.public_reference_cases), with the
    operator's decisions: a library source."""
    from lwt.refine_run import public_reference_cases
    return operation_placer(paths, contrast._runner(paths), public_reference_cases(paths, cve)[1], cve,
                            operation_decisions())


def scratch_placer(paths: LwtPaths, cve: str) -> Callable[[dict], dict]:
    """`operation_placer` for scratch on a target's public fixed version: the call must be verified, flow is not
    required (nobody reviews a target's sites)."""
    from lwt.refine_run import public_reference_cases
    return operation_placer(paths, contrast._runner(paths), public_reference_cases(paths, cve)[1], cve,
                            require_flow=False)


# -- steps 3 and 4: the draft and its repairs ---------------------------------------------------------------------

def write_entry(*, ws: Path, out: Path, query: Path, fill: Mapping[str, str], ask: Ask, host: Host | None,
                rounds: int = ROUNDS) -> dict:
    """The draft window in WS (reset to QUERY's pack, the factored query as query.ql), then at most ROUNDS repair
    windows while an applicable form is wrong. Each version the agent writes is frozen under OUT/v<N> and scored on
    HOST (None: no usable fixture, so nothing is scored and no repair runs). Returns every version and the final one
    (None if the draft wrote no entry)."""
    record: dict[str, Any] = {"versions": [], "final": None, "why": None}
    reset_workspace(ws, query, "query.ql")
    (ws / "conditions.txt").unlink(missing_ok=True)
    ask("write_entry", ENTRY_PROMPT.read_text().format(**fill))
    current = _version(ws, out / "v0", 0, host, record)
    if current is None:
        record["why"] = "no entry written"
        return record
    for rnd in range(1, rounds + 1 if host is not None else 1):
        if current["row"].get("all_right"):
            break
        installed = current["row"].get("installed")
        reset_workspace(ws, Path(installed) if installed else query, "query.ql")
        (ws / "entry.qll").write_text(current["code"])
        (ws / "conditions.txt").write_text(current["conditions"] + "\n")
        shutil.rmtree(ws / "examples", ignore_errors=True)
        ask(f"repair_entry_{rnd}", REPAIR_PROMPT.read_text().format(
            **fill, feedback=feedback(current["row"], host.manifest, host.src, ws)))
        revised = _version(ws, out / f"v{rnd}", rnd, host, record, previous=current)
        if revised is not None and no_worse(revised["row"], current["row"]):
            current = revised
        record["versions"][-1]["kept"] = current is revised
    record["final"] = current
    return record


def _version(ws: Path, out: Path, n: int, host: Host | None, record: dict, previous: dict | None = None) -> dict | None:
    """The entry the window left in WS, frozen under OUT and scored (a code the previous version had keeps its
    score), appended to RECORD's versions; None if no entry.qll is there."""
    entry, cond = ws / "entry.qll", ws / "conditions.txt"
    if not entry.is_file():
        record["versions"].append({"version": n, "written": False, "kept": False})
        return None
    written = entry.read_text()
    code, conditions = with_bindingset(written), cond.read_text().strip() if cond.is_file() else ""
    out.mkdir(parents=True)
    (out / "entry.qll").write_text(code)
    (out / "conditions.txt").write_text(conditions + "\n")
    problems = entry_problems(code)
    if previous is not None and code == previous["code"]:
        row = previous["row"]
    elif problems:
        row = {"error_kind": "format", "why": "; ".join(problems)}
    elif host is None:
        row = {"error_kind": "no_host", "why": "no usable fixture: nothing to score the entry on"}
    else:
        row = host.score(slot_library(code), out)
    v = {"version": n, "written": True, "code": code, "conditions": conditions, "entry": str(out / "entry.qll"),
         "entry_sha256": file_sha256(out / "entry.qll"), "unchanged": previous is not None and code == previous["code"],
         "bindingset_added": code != written, "problems": problems, "row": row, "kept": True}
    record["versions"].append(v)
    return v


def ran(row: Mapping) -> bool:
    return row.get("error_kind") is None


def no_worse(new: Mapping, current: Mapping) -> bool:
    """Whether a revision's host row may replace the current one's: any revision replaces a current entry that did
    not run; otherwise the revision must run and get at least as many applicable forms right."""
    return not ran(current) or ran(new) and new["forms_right"] >= current["forms_right"]


def _alert(flag: bool) -> str:
    return "an alert" if flag else "no alert"


def feedback(row: Mapping, manifest: Mapping, src: Path, ws: Path) -> str:
    """The repair window's evidence: if the rule ran, each failing applicable form, its files copied to
    WS/examples/<FORM>/, with the expected outcome and the rule's verdict on each of its marked lines; nothing about
    the forms it gets right or that are not applicable. Otherwise why it did not run."""
    if not ran(row):
        return "The rule could not be run on the programs:\n\n" + error_text(row)
    forms = {f["kind"]: f for f in contrast.made(manifest)}
    lines = []
    for kind, graded in row["forms"].items():
        if not graded["applicable"] or graded["right"]:
            continue
        form = forms[kind]
        (ws / "examples" / kind).mkdir(parents=True)
        for name in form["files"]:
            shutil.copy2(src / name, ws / "examples" / kind / name)
        helpers = [f"`examples/{kind}/{n}`" for n in form["files"] if n != form["file"]]
        verdicts = " ".join(f"Line {s['line']}: expected {_alert(s['must_alert'])}; the rule gives "
                            f"{_alert(s['alerted'])}." for s in graded["sinks"])
        lines.append(f"- Form {kind}: `examples/{kind}/{form['file']}`"
                     + (f" (with {', '.join(helpers)})" if helpers else "")
                     + f", method `{form['method']}`, input parameter `{form['source']}`. {verdicts}")
    return "On these programs the rule gives the wrong outcome:\n\n" + "\n".join(lines)


def error_text(row: Mapping) -> str:
    """Why a version did not run: its form problems, or CodeQL's error lines from the log its error names (and that
    log's .stderr.log, where CodeQL writes them)."""
    if row.get("error_kind") == "format":
        return f"`entry.qll` is not in the required form: {row['why']}."
    m = re.search(r"see (\S+)$", str(row.get("why") or ""))
    logs = [Path(m.group(1)), Path(m.group(1)).with_suffix(".stderr.log")] if m else []
    errors = [x.strip() for log in logs if log.is_file() for x in log.read_text().splitlines() if "ERROR" in x][:20]
    return f"CodeQL reported ({row.get('error_kind')}):\n\n" + "\n".join(f"    {e}" for e in errors or [row.get("why")])


# -- step 5: admission --------------------------------------------------------------------------------------------

def a1_check(query: Path, reference: Sequence[Case], predict: Predict, out: Path) -> dict:
    """A1: QUERY (the factored query with the entry installed) separates the historical pair under QLCoder's rule,
    and its slot stubbed to none() changes a verdict there (lwt.components.removal). An evaluation that did not run
    is no evidence: A1 fails."""
    preds = {c.case_id: predict(query, c)[0] for c in reference}
    separated = all(preds[c.case_id] is c.expected for c in reference)
    rem = removal(query, out, reference, predict, preds)
    why = ([] if separated else [f"the historical pair is not separated: {preds}"]) + \
        ([] if rem["result"] == "used" else [f"removing the slot changes no verdict ({rem['result']})"])
    return {"ok": not why, "why": why, "predictions": preds,
            "removal": {k: rem.get(k) for k in ("result", "changes", "not_run", "without", "why")}}


def criteria(row: Mapping, builtin: Mapping) -> dict:
    """A2, A3 and A4 (protocol §2) for an entry's graded host ROW and the built-in rule's graded row on the same
    fixture. A2: every marked line that must alert, in the applicable forms, alerts (the broken forms and TWO_SINKS's
    unchecked copy); A3: every one that must not, does not (the forms that keep the fix and TWO_SINKS's checked use);
    A4: one more complete pair than the built-in rule, and no line that must alert where the built-in rule alerts and
    the entry does not."""
    if not ran(row):
        why = [f"the rule did not run on the host ({row.get('error_kind')})"]
        return {k: {"ok": False, "why": why} for k in ("A2", "A3", "A4")}
    lines = [(k, s) for k, f in row["forms"].items() if f["applicable"] for s in f["sinks"]]
    missed = [f"{k} line {s['line']}" for k, s in lines if s["must_alert"] and not s["alerted"]]
    silenced_wrongly = [f"{k} line {s['line']}" for k, s in lines if not s["must_alert"] and s["alerted"]]
    out = {"A2": {"ok": not missed, "why": [f"no alert where one is expected: {missed}"] if missed else []},
           "A3": {"ok": not silenced_wrongly,
                  "why": [f"an alert where none is expected: {silenced_wrongly}"] if silenced_wrongly else []}}
    if not ran(builtin):
        out["A4"] = {"ok": False, "why": [f"the built-in rule did not run on the host ({builtin.get('error_kind')})"]}
        return out
    caught = {(k, s["line"]) for k, f in builtin["forms"].items() if f["applicable"] for s in f["sinks"]
              if s["must_alert"] and s["alerted"]}
    newly = [f"{k} line {s['line']}" for k, s in lines if (k, s["line"]) in caught and not s["alerted"]]
    more = row["pairs_right"] - builtin["pairs_right"]
    why = ([f"it completes {row['pairs_right']} of {row['pairs_total']} pairs and the built-in rule "
            f"{builtin['pairs_right']}: not one more"] if more < 1 else []) + \
        ([f"it misses what the built-in rule catches: {newly}"] if newly else [])
    out["A4"] = {"ok": not why, "why": why, "pairs_over_builtin": more,
                 "pairs_beyond": sorted(p for p, ok in row["pairs"].items() if ok and not builtin["pairs"].get(p))}
    return out


def scorecard(row: Mapping) -> dict:
    """A host row without its paths: per form, applicable, right and its marked lines; per pair, complete; totals."""
    keep = ("error_kind", "why", "forms", "pairs", "two_sinks", "forms_right", "forms_applicable", "pairs_right",
            "pairs_total", "all_right", "alerts", "alerts_unmarked", "result_key")
    return {k: row[k] for k in keep if k in row}


# -- step 1, and the wiring of one attempt -------------------------------------------------------------------------

CODEQL_ONLY = ("codeql",)                            # the MCP servers a Target window may offer (S6-L01)


def label_check(run_dir: Path, manifest: Mapping, javac: Path) -> dict:
    """The confined execution label check of a lift's contrast tree (lwt.contrast_labels.check: every form run under
    Landlock on the CVE's own input and a second one), recorded in contrast/label_check.json. Raises if the tree does
    not compile."""
    from lwt import contrast_labels
    record = contrast_labels.check(run_dir / "contrast" / "src", manifest, javac)
    _write(run_dir / "contrast" / "label_check.json", record)
    return record


def label_gate(check: Mapping, manifest: Mapping) -> dict:
    """The execution gate (protocol §2, decided 22 Nov): per form, whether execution agrees with its label (the
    operations the CVE's own input reaches are those the form says must alert; None: not evaluated). A lift is usable
    only if no applicable form is contradicted and WRONG_VALUE is evaluated and confirmed; the other applicable forms
    that were not evaluated are dropped as inapplicable."""
    rows = {r["kind"]: r for r in check["classes"]}
    forms, contradicted, unevaluated = {}, [], []
    for f in contrast.made(manifest):
        r = rows.get(f["kind"]) or {}
        forms[f["kind"]] = {"applicable": f["applicable"], "agrees": r.get("agrees"),
                            "file_agrees": r.get("file_agrees"), "why": r.get("why")}
        if f["applicable"] and r.get("agrees") is False:
            contradicted.append(f["kind"])
        elif f["applicable"] and r.get("agrees") is None:
            unevaluated.append(f["kind"])
    why = ([f"execution contradicts the labels of {contradicted}"] if contradicted else []) + \
        ([] if (forms.get("WRONG_VALUE") or {}).get("agrees") is True else
         ["WRONG_VALUE's label is not confirmed by execution"])
    return {"usable": not why, "why": "; ".join(why) or None, "forms": forms,
            "dropped": [k for k in unevaluated if k != "WRONG_VALUE"]}


def startup_tools(events: Path) -> dict | None:
    """The MCP servers and MCP tools a window's startup record (Claude Code's init event in EVENTS) offered; None if
    there is no such record."""
    if not events.is_file():
        return None
    for line in events.read_text().splitlines():
        ev = json.loads(line) if line.strip() else {}
        if ev.get("type") == "system" and ev.get("subtype") == "init":
            return {"mcp_servers": sorted(str(x.get("name")) for x in ev.get("mcp_servers") or []),
                    "mcp_tools": sorted(t for t in ev.get("tools") or [] if t.startswith("mcp__"))}
    return None


def check_startup(window: str, startup: dict | None, allowed: Sequence[str]) -> dict:
    """WINDOW's startup tools, checked: no MCP server and no MCP tool outside ALLOWED. An offer outside it is an
    isolation violation that stops the attempt (RuntimeError, as Target.ask stops)."""
    if startup is not None:
        bad = [x for x in startup["mcp_servers"] if x not in allowed] + \
            [t for t in startup["mcp_tools"] if t.split("__")[1] not in allowed]
        if bad:
            raise RuntimeError(f"isolation_violation: window {window} offered {bad}, beyond {list(allowed)}")
    return {"window": window, "startup": startup}


def checked_ask(t, windows: list) -> Ask:
    """Target T's window, then its startup record checked for the CodeQL server only and appended to WINDOWS."""
    def ask(phase: str, prompt: str) -> None:
        t.ask(phase, prompt)
        events = (t.invocations[-1] if t.invocations else {}).get("events")
        windows.append(check_startup(phase, startup_tools(Path(events)) if events else None, CODEQL_ONLY))
    return ask


def prepare_contrasts(cve: str, lift_run: str, *, paths: LwtPaths, lift: Callable = contrast.lift,
                      reached: Callable[[LwtPaths, str], list] = default_reached) -> dict:
    """Step 1 in runs/<LIFT_RUN>: one lifting window (public inputs only, with the REACHED methods that read or write
    files), the expansion, the label gate, the database and its reach check. Returns whether the fixture is usable
    and, if not, at which stage and why."""
    from lwt.codeql_runner import CodeQLError
    shown = reached(paths, cve)
    s = lift(cve, paths=paths, run_id=lift_run, public_only=True,
             reached=[(m["where"], m["text"]) for m in shown])
    run_dir = paths.runs / lift_run
    rec: dict[str, Any] = {"lift_run": lift_run, "fixture": s.get("fixture"), "fixture_sha256": s.get("fixture_sha256"),
                           "usable": False, "stage": None, "why": None,
                           "reached": [{k: m[k] for k in ("where", "distance", "calls")} for m in shown],
                           "prompt_version": (s.get("provenance") or {}).get("prompt_version")}
    kind = (s.get("invocation") or {}).get("error_kind")
    if kind in ("rate_limited", "isolation_violation", "budget"):   # a stop, as Target.ask treats it: not a result
        raise RuntimeError(f"{kind}: the lifting window was stopped")
    events = sorted((run_dir / "invocations").glob("*/events.jsonl"))
    rec["window"] = check_startup("lift_fixture", startup_tools(events[-1]) if events else None, ())
    if s.get("fixture_error"):
        return {**rec, "stage": "lift", "why": s["fixture_error"]}
    try:
        fix = s["provenance"].get("fix")
        if fix is None:                         # a lift from before S6-C13: its methods read again (S6-L06)
            fix = contrast.fix_record(paths, cve, public_only=True)
            if [x["where"] for x in fix["methods"]] != s["provenance"].get("methods"):
                return {**rec, "stage": "expand",
                        "why": f"the fix's methods are no longer those the lift saw: {s['provenance'].get('methods')}"}
        m = contrast.expand(Path(s["fixture"]), run_dir / "contrast", contrast.javac_path(paths), fix)
    except contrast.FixtureError as e:
        return {**rec, "stage": "expand", "why": str(e)}
    rec.update(manifest=str(run_dir / "contrast" / "manifest.json"),
               manifest_sha256=file_sha256(run_dir / "contrast" / "manifest.json"), grounded=m["grounded"])
    if not m["grounded"]:
        return {**rec, "stage": "grounding", "why": m["why"]}
    rec.update(host_query_sha256=m["host_query_sha256"], source_digest=m["source_digest"], pairs=m["pairs"],
               forms={f["kind"]: {"applicable": f["applicable"], "why": f["why"].splitlines()[0]} for f in m["forms"]})
    if not (rec["forms"].get("WRONG_VALUE") or {}).get("applicable"):
        why = (rec["forms"].get("WRONG_VALUE") or {}).get("why", "not made")
        return {**rec, "stage": "wrong_value", "why": f"WRONG_VALUE is not applicable ({why}): the check's binding to "
                                                     "the value would go untested"}
    try:
        gate = rec["labels"] = label_gate(label_check(run_dir, m, contrast.javac_path(paths)), m)
    except subprocess.CalledProcessError as e:
        return {**rec, "stage": "labels", "why": f"the label check could not compile the forms: {e.stderr[:300]}"}
    if not gate["usable"]:
        return {**rec, "stage": "labels", "why": gate["why"]}
    rec["dropped"] = gate["dropped"]
    try:
        built = contrast.build(run_dir, paths=paths)
    except CodeQLError as e:
        return {**rec, "stage": "database", "why": f"{e.kind.value}: {e}"}
    rec["db_key"] = built["db_key"]
    if not built["usable"]:
        return {**rec, "stage": "reach", "why": built["why"]}
    return {**rec, "usable": True}


def lift_run(run_id: str, n: int) -> str:
    """The run of RUN_ID's Nth lift: <RUN_ID>-lift, then <RUN_ID>-lift2."""
    return f"{run_id}-lift" if n == 1 else f"{run_id}-lift{n}"


def prepare_fixture(cve: str, run_id: str, *, paths: LwtPaths, prepare: Callable = prepare_contrasts,
                    place: Callable[[dict], dict] | None = None, lifts: list | None = None,
                    on_lift: Callable[[dict], None] | None = None) -> dict:
    """Step 1 with one re-lift: PREPARE's record of the first usable lift of at most LIFTS (each in its own run,
    `lift_run`), or of the last one; with every lift's record under "lifts". PLACE (`operation_placer`) checks a
    usable lift's operation in the source's fixed code and may make it unusable. Each lift's record is appended to
    LIFTS (the caller's list) and passed to ON_LIFT as it completes, so a stop in a later lift loses none."""
    lifts = [] if lifts is None else lifts
    for n in range(1, LIFTS + 1):
        rec = prepare(cve, lift_run(run_id, n), paths=paths)
        lifts.append(place(rec) if rec["usable"] and place is not None else rec)
        if on_lift is not None:
            on_lift(lifts[-1])
        if lifts[-1]["usable"]:
            break
    return {**lifts[-1], "lifts": list(lifts)}


def lift_row(rec: Mapping) -> dict:
    """What the journal and the summary keep of a lift: its run, whether it is usable, why not, its fixture."""
    return {**{k: rec.get(k) for k in ("lift_run", "usable", "stage", "why", "fixture_sha256")},
            "labels": (rec.get("labels") or {}).get("forms")}


def conditions_diagnostic(row: Mapping, bare: Mapping) -> dict:
    """What an entry's prerequisites do on its fixture (a diagnostic, never a gate): BARE is the host row of the entry
    without them (`slot_library(conditions=False)`), ROW the entry's. The forms whose verdict changes and the marked
    lines whose alert changes, with BARE's scorecard."""
    if not (ran(row) and ran(bare)):
        return {"ran": False, "why": bare.get("why") if ran(row) else row.get("why"), "scorecard": scorecard(bare)}
    forms = {k: {"entry": f["right"], "no_conditions": bare["forms"][k]["right"]} for k, f in row["forms"].items()
             if f["right"] != bare["forms"][k]["right"]}
    lines = [f"{k} line {s['line']}: {_alert(s['alerted'])} with, {_alert(b['alerted'])} without"
             for k, f in row["forms"].items() for s, b in zip(f["sinks"], bare["forms"][k]["sinks"])
             if s["alerted"] != b["alerted"]]
    return {"ran": True, "forms_changed": forms, "alerts_changed": lines, "scorecard": scorecard(bare)}


def tokens(paths: LwtPaths, runs: Sequence[str]) -> dict:
    """The ledger's usage of RUNS (every invocation, settled or not): per run, and the totals. Unresolved invocations
    are listed, never counted as zero (lwt.budget)."""
    from lwt.budget import Ledger
    ledger = Ledger(paths.ledger)
    per = {r: ledger.run_usage(r) for r in runs}
    return {"runs": per, "total": {k: sum(u["tokens"][k] for u in per.values()) for k in TOKENS},
            "invocations": sum(u["invocations"] for u in per.values()),
            "unresolved": [i for u in per.values() for i in u["unresolved"]]}


def _jsonl(path: Path) -> list[dict]:
    return [json.loads(x) for x in path.read_text().splitlines() if x.strip()] if path.exists() else []


def _append(path: Path, row: Mapping) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a") as f:
        f.write(json.dumps(row, default=str) + "\n")


def _stamp() -> str:
    return f"{datetime.now():%Y%m%d-%H%M%S}"


def _write(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, default=str) + "\n")


def factor_seed(t, ask: Ask) -> dict:
    """Step 2: lwt.stage6.factor on Target T's seed with ASK's window, checked on its public reference pair."""
    from lwt.stage6 import alert_sites, factor
    return factor(seed=t.seed, ws=t.ws, out=t.out, repository=t.fill["repository"], cve=t.cve, reference=t.reference,
                  ask=ask, site_of=lambda q, c: alert_sites(t.runner, q, c))


def build_entry(cve: str, fit: int, *, paths: LwtPaths, batch: str = "main", make_target: Callable = Target,
                prepare: Callable = prepare_contrasts, make_host: Callable = Host,
                factor_step: Callable = factor_seed, make_place: Callable = default_placer) -> dict:
    """One attempt at CVE's entry for FIT in BATCH (steps 1-6), under CVE's lock (D-047). A source has one decided
    attempt per fit and batch; an attempt that a window's stop (budget, rate limit, isolation) ended is recorded
    as stopped and may be repeated. Returns the attempt's summary. MAKE_TARGET, PREPARE, MAKE_HOST, FACTOR_STEP and
    MAKE_PLACE are the production wiring unless a test passes fakes."""
    from lwt.process import cve_lock
    meta = sources().get(cve)
    if meta is None:
        raise SystemExit(f"{cve} is not a construction subject; its code is not opened")
    root, seed_run = store(paths, batch), seed_runs()[cve]
    journal = root / "attempts.jsonl"
    with cve_lock(cve, paths.data):             # numbered and journaled only once the lock is held
        earlier = [r for r in _jsonl(journal) if r["cve"] == cve and r["fit"] == fit]
        if any(r.get("decided") for r in earlier):
            raise SystemExit(f"{cve} already has its fit-{fit} entry in batch {batch} (one decided attempt per fit)")
        n = len({r["attempt"] for r in earlier}) + 1
        attempt, run_id = f"{cve}-fit{fit}-{n}", f"l-{cve}-fit{fit}-{n}-{_stamp()}"
        ident = {"attempt": attempt, "cve": cve, "fit": fit, "batch": batch, "seed_run": seed_run,
                 "runs": [*(lift_run(run_id, n) for n in range(1, LIFTS + 1)), run_id]}
        _append(journal, {**ident, "event": "started", "at": _stamp()})
        rec: dict[str, Any] = {**ident, "groups": {g: meta[g] for g in GROUPS}, "model": MODEL, "admitted": False,
                               "why": [], "stopped": None, "windows": [], "lifts": []}

        def on_lift(lift: Mapping) -> None:            # each lift as it completes (review S6-L03)
            _append(journal, {**ident, "event": "lift", "at": _stamp(), "lift": lift_row(lift)})
        try:
            _attempt(rec, run_id=run_id, paths=paths, make_target=make_target, prepare=prepare, make_host=make_host,
                     factor_step=factor_step, make_place=make_place, on_lift=on_lift)
        except RuntimeError as e:               # a window's stop: budget, rate limit, isolation (Target.ask)
            rec["stopped"] = str(e)
            rec["why"].append(f"stopped: {e}")
        rec["tokens"] = tokens(paths, ident["runs"])
        rec["runs"] = [r for r in ident["runs"] if (paths.runs / r).is_dir()]      # the runs that started
        rec["decided"] = rec["stopped"] is None
        summary = record_entry(root / "entries" / attempt, rec)
        if (paths.runs / run_id).is_dir():
            _write(paths.runs / run_id / "library_summary.json", rec)
        _append(journal, {**ident, "event": "finished", "at": _stamp(), "decided": rec["decided"],
                          "admitted": rec["admitted"], "why": rec["why"], "tokens": rec["tokens"]["total"]})
    return summary


def _attempt(rec: dict, *, run_id: str, paths: LwtPaths, make_target: Callable, prepare: Callable,
             make_host: Callable, factor_step: Callable, make_place: Callable, on_lift: Callable) -> None:
    cve, seed_run = rec["cve"], rec["seed_run"]
    pre = rec["fixture"] = prepare_fixture(cve, run_id, paths=paths, prepare=prepare, place=make_place(paths, cve),
                                           lifts=rec["lifts"], on_lift=on_lift)
    if not pre["usable"]:
        rec["why"].append("no usable fixture in " + str(len(pre["lifts"])) + " lifts: " +
                          "; ".join(f"lift {n} ({x['stage']}): {x['why']}" for n, x in enumerate(pre["lifts"], 1)))
        return
    t = make_target(seed_run, run_id, stage=STAGE, condition=CONDITION, public_only=True, retrieval=False)
    rec["harness"], rec["model"], rec["run_dir"] = t.harness, t.model, str(t.run_dir)
    rec["invocations"], rec["evaluations"] = t.invocations, t.evaluations      # filled in as the attempt goes on
    ask = checked_ask(t, rec["windows"])
    fac = rec["factoring"] = factor_step(t, ask)
    if not fac["accepted"]:
        rec["why"].append(f"factoring rejected: {fac['why']}")
        return
    factored = Path(fac["factored"])
    host = make_host(t.runner, paths.runs / pre["lift_run"], factored, pre.get("dropped") or ())
    rec["description"], rec["operation_check"] = pre.get("fixture_operation"), pre.get("operation_check")
    builtin = host.score(BUILTIN_SLOT, t.out / "builtin")
    rec["builtin"] = scorecard(builtin)
    w = write_entry(ws=t.ws, out=t.out / "entry", query=factored,
                    fill={"cve": t.cve, "repository": t.fill["repository"]}, ask=ask, host=host)
    rec["versions"] = [{k: v for k, v in x.items() if k != "code"} for x in w["versions"]]
    final = rec["final"] = w["final"]
    if final is None:
        rec["why"].append(w["why"])
        return
    if final["problems"]:
        rec["why"].append(f"the entry is not in the required form: {final['problems']}")
    installed = final["row"].get("installed")
    a1 = (a1_check(Path(installed), t.reference, t.predict, t.out / "a1-removed") if installed
          else {"ok": False, "why": ["the entry was not installed (it is not in the required form)"]})
    if installed and ran(final["row"]):            # a diagnostic, not a gate (22 Nov decision)
        rec["no_conditions"] = conditions_diagnostic(
            final["row"], host.score(slot_library(final["code"], conditions=False), t.out / "no-conditions"))
    rec["criteria"] = {"A1": a1, **criteria(final["row"], builtin)}
    rec["admitted"] = all(c["ok"] for c in rec["criteria"].values())
    rec["why"] += [f"{k}: {why}" for k, c in rec["criteria"].items() for why in c["why"]]
    rec["provenance"] = {
        "code": t.code, "harness": t.harness, "model": t.model, "cli_version": t.pins[t.harness].version,
        "seed_run": seed_run, "seed_query": t.seed_query, "seed_sha256": file_sha256(t.seed), "diff": t.diff,
        "factored_sha256": file_sha256(factored), "factored_pack_digest": tree_digest(pack_root(factored)),
        "fixture_sha256": pre["fixture_sha256"], "manifest_sha256": pre["manifest_sha256"],
        "host_query_sha256": pre["host_query_sha256"], "contrast_db": pre["db_key"],
        "prompts_sha256": {p.name: file_sha256(p) for p in (ENTRY_PROMPT, REPAIR_PROMPT, contrast.PROMPT)}}


def record_entry(out: Path, rec: Mapping) -> dict:
    """The attempt's entry record under OUT: entry.qll, conditions.txt and slot.qll (the installer's library) if an
    entry was written, and summary.json, admitted or rejected with the reasons. Returns the summary."""
    out.mkdir(parents=True)
    final = rec.get("final")
    files = {}
    if final is not None:
        (out / "entry.qll").write_text(final["code"])
        (out / "conditions.txt").write_text(final["conditions"] + "\n")
        (out / "slot.qll").write_text(slot_library(final["code"]))
        files = {n: file_sha256(out / n) for n in ("entry.qll", "conditions.txt", "slot.qll")}
    row = (final or {}).get("row") or {}
    builtin = rec.get("builtin") or {}
    a4 = (rec.get("criteria") or {}).get("A4") or {}
    desc = rec.get("description") or {}
    summary = {
        "source_cve": rec["cve"], "fit": rec["fit"], "batch": rec["batch"], "attempt": rec["attempt"],
        "admitted": rec["admitted"], "decided": rec.get("decided"), "why": rec["why"], "stopped": rec.get("stopped"),
        "conditions": final["conditions"] if final else None,
        "operation": (rec.get("operation_check") or {}).get("operation"),     # the offer's tuple: the verified call
        "operation_locations": (rec.get("operation_check") or {}).get("matches"),
        "operation_review": (rec.get("operation_check") or {}).get("review"),
        "operation_rule": (rec.get("fixture") or {}).get("operation_rule"),
        "operation_decision": (rec.get("fixture") or {}).get("operation_decision"),
        "fixture_operation": desc.get("operation"), "fixture_operations": desc.get("operations"),
        "check_calls": desc.get("check_calls"), "description_note": desc.get("why"),
        "pairs_completed": row.get("pairs_right") if ran(row) and row else None,
        "scorecard": scorecard(row) if row else None, "builtin": builtin or None,
        "gain_over_builtin": ({"pairs": a4.get("pairs_over_builtin"), "pairs_beyond": a4.get("pairs_beyond")}
                              if "pairs_over_builtin" in a4 else None),
        "criteria": rec.get("criteria"),
        "fixture": {k: (rec.get("fixture") or {}).get(k) for k in ("lift_run", "usable", "stage", "why", "grounded",
                                                                     "fixture_sha256", "pairs", "forms")},
        "lifts": [lift_row(x) for x in rec.get("lifts") or []],
        "labels": (rec.get("fixture") or {}).get("labels"),           # each form's execution result (the used lift)
        "dropped": (rec.get("fixture") or {}).get("dropped"),
        "no_conditions": rec.get("no_conditions"),
        "windows": [*(x["window"] for x in rec.get("lifts") or [] if x.get("window")), *(rec.get("windows") or [])],
        "factoring": {k: (rec.get("factoring") or {}).get(k) for k in ("accepted", "why", "factored", "diff",
                                                                       "operator_checked")},
        "repairs": sum(1 for v in rec.get("versions") or [] if v["version"] > 0),
        "versions": [{"version": v["version"], "written": v["written"], "kept": v.get("kept"),
                      "unchanged": v.get("unchanged"), "entry_sha256": v.get("entry_sha256"),
                      "error_kind": (v.get("row") or {}).get("error_kind"),
                      "forms_right": (v.get("row") or {}).get("forms_right"),
                      "forms_applicable": (v.get("row") or {}).get("forms_applicable"),
                      "pairs_right": (v.get("row") or {}).get("pairs_right")} for v in rec.get("versions") or []],
        "files_sha256": files,
        "provenance": {"source_cve": rec["cve"], "groups": rec["groups"], "fit": rec["fit"], "batch": rec["batch"],
                       "model": rec["model"], "runs": rec["runs"], **(rec.get("provenance") or {})},
        "tokens": rec.get("tokens"),
    }
    _write(out / "summary.json", summary)
    return summary


# -- library fits and the report -----------------------------------------------------------------------------------

def decided(root: Path, fit: int) -> dict[str, dict]:
    """Each source's decided attempt for FIT: its entry summary."""
    out = {}
    for row in _jsonl(root / "attempts.jsonl"):
        if row["fit"] == fit and row["event"] == "finished" and row["decided"]:
            out[row["cve"]] = json.loads((root / "entries" / row["attempt"] / "summary.json").read_text())
    return out


def freeze_fit(fit: int, *, paths: LwtPaths, batch: str = "main", copy_to: Path | None = None) -> dict:
    """The library fit: FIT's admitted entries copied under store/fit<FIT>/entries/<CVE>/ with LIBRARY.json (each
    entry's hashes, ranking fields and eligibility; the rejected and missing sources; the cost of every attempt of
    the fit, rejected and unfinished ones included), frozen once (refused if it exists) and copied to COPY_TO
    (reports/stage6/library/<batch>/fit<FIT>/)."""
    root = store(paths, batch)
    out = root / f"fit{fit}"
    if out.exists():
        raise SystemExit(f"{out} is already frozen")
    chosen = decided(root, fit)
    entries, rejected = [], []
    for cve, s in sorted(chosen.items()):
        if not s["admitted"]:
            rejected.append({"source_cve": cve, "attempt": s["attempt"], "why": s["why"]})
            continue
        dst = out / "entries" / cve
        shutil.copytree(root / "entries" / s["attempt"], dst)
        entries.append({"source_cve": cve, "attempt": s["attempt"], "dir": f"entries/{cve}",
                        "entry_sha256": file_sha256(dst / "entry.qll"), "slot_sha256": file_sha256(dst / "slot.qll"),
                        "summary_sha256": file_sha256(dst / "summary.json"), "pairs_completed": s["pairs_completed"],
                        "operation": s["operation"], "check_calls": s["check_calls"],
                        "groups": s["provenance"]["groups"]})
    attempts = sorted({r["attempt"]: r for r in _jsonl(root / "attempts.jsonl") if r["fit"] == fit}.values(),
                      key=lambda r: r["attempt"])
    runs = sorted({run for r in attempts for run in r["runs"]})
    lib = {"name": f"{batch}-fit{fit}", "batch": batch, "fit": fit, "frozen_at": _stamp(), "model": MODEL,
           "code": code_state(REPO_ROOT), "entries": entries, "rejected": rejected,
           "missing": sorted(set(sources()) - set(chosen)), "attempts": [r["attempt"] for r in attempts],
           "cost": tokens(paths, runs),
           "entries_digest": tree_digest(out / "entries") if entries else None}
    _write(out / "LIBRARY.json", lib)
    lib["library_sha256"] = file_sha256(out / "LIBRARY.json")
    _append(root / "fits.jsonl", {k: lib[k] for k in ("name", "batch", "fit", "frozen_at", "entries_digest",
                                                       "library_sha256", "missing")})
    copy = copy_to or FITS / batch / f"fit{fit}"
    if copy.exists():
        shutil.rmtree(copy)
    shutil.copytree(out, copy)
    return lib


def _yn(v) -> str:
    return {True: "yes", False: "no", None: "–"}[v]


def _verdicts(preds: Mapping) -> str:
    return ", ".join(f"{k.removeprefix('reference-')} {'alerts' if v else 'quiet' if v is False else 'not run'}"
                     for k, v in sorted(preds.items(), reverse=True))


def _fixture_lines(paths: LwtPaths, s: Mapping) -> list[str]:
    """The attempt's runs and its fixture's forms that are not applicable, with why (from the summary, or else the
    lift run's manifest)."""
    fx = s.get("fixture") or {}
    out = ["", "Runs: " + ", ".join(f"`{r}`" for r in s["provenance"]["runs"]) + "."]
    lifted = paths.runs / (fx.get("lift_run") or "-") / "lift_summary.json"
    if lifted.exists():
        prov = json.loads(lifted.read_text())["provenance"]
        out[-1] += (f" Lifting prompt {prov.get('prompt_version') or 'before v3'} (SHA-256 {prov['prompt_sha256'][:12]}),"
                    f" code {prov['code']['commit'][:7]}.")
    forms = fx.get("forms")
    if forms is None and fx.get("lift_run"):
        manifest = paths.runs / fx["lift_run"] / "contrast" / "manifest.json"
        if manifest.exists():
            forms = {f["kind"]: {"applicable": f["applicable"], "why": f["why"].splitlines()[0]}
                     for f in json.loads(manifest.read_text())["forms"]}
    skipped = [f"{k} ({f['why']})" for k, f in (forms or {}).items() if not f["applicable"]]
    if skipped:
        out.append("Forms not applicable: " + "; ".join(skipped) + ".")
    lifts = s.get("lifts") or []
    if len(lifts) > 1 or (lifts and not lifts[-1]["usable"]):
        out.append("Lifts: " + "; ".join(f"`{x['lift_run']}` " + ("usable" if x["usable"] else
                                                                 f"unusable at {x['stage']}: {x['why']}")
                                          for x in lifts) + ".")
    return out


SHORT = contrast.SHORT


ACCEPTING = ("flow", "operator accepted", "verified; flow not required")     # operation_placer's accepting rules


def report(*, paths: LwtPaths, batch: str = "main") -> str:
    """reports/stage6/library.md's text: every attempt of BATCH, its criteria and scorecard against the built-in
    rule, and the frozen fits; generated from the records only."""
    root = store(paths, batch)
    rows = _jsonl(root / "attempts.jsonl")
    finished = {r["attempt"]: r for r in rows if r["event"] == "finished"}
    started = {r["attempt"]: r for r in rows if r["event"] == "started"}
    out = [f"# Stage 6 library of conditional protection summaries: batch `{batch}`", "",
           f"Generated by `python -m lwt.library report --batch {batch}` from `{root}` (attempts.jsonl, each attempt's "
           "summary.json, each fit's LIBRARY.json). Protocol: docs/STAGE6_PROTOCOL.md §2; method: `lwt.library`'s "
           "docstring. Every agent step is one window of claude-sonnet-5-5 through lwt.harness. Labels on the "
           "contrast forms are construction labels, grounded in the patch and the edit; none comes from a model.", "",
           "## Attempts", "",
           "| Attempt | Fixture | Factoring | Entry | Repairs | A1 | A2 | A3 | A4 | Admitted | Output tokens | Total tokens |",
           "|---|---|---|---|---|---|---|---|---|---|---|---|"]
    summaries = {}
    for attempt in sorted(started):
        if attempt not in finished:
            out.append(f"| {attempt} | unfinished | | | | | | | | no | | |")
            continue
        s = summaries[attempt] = json.loads((root / "entries" / attempt / "summary.json").read_text())
        fx, lifts = s["fixture"], s.get("lifts") or []
        fixture = "usable" if fx.get("usable") else f"unusable ({fx.get('stage')})" if fx.get("stage") else "–"
        fixture += f", lift {len(lifts)}" if len(lifts) > 1 else ""
        fac = s["factoring"] or {}
        factoring = "–" if fac.get("accepted") is None else "accepted" if fac["accepted"] else "rejected"
        crit = s.get("criteria") or {}
        tok = (s.get("tokens") or {}).get("total") or {}
        out.append(f"| {attempt} | {fixture} | {factoring} | {_yn(bool(s['files_sha256']))} | {s['repairs']} | "
                   + " | ".join(_yn((crit.get(k) or {}).get("ok")) for k in ("A1", "A2", "A3", "A4"))
                   + f" | {_yn(s['admitted'])} | {tok.get('output', '–')} | {tok.get('total', '–')} |")
    for attempt, s in summaries.items():
        out += ["", f"### {attempt}", ""]
        if s["stopped"]:
            out.append(f"Stopped: {s['stopped']}.")
        out.append("Admitted." if s["admitted"] else "Rejected: " + "; ".join(s["why"]) + ".")
        out += _fixture_lines(paths, s)
        calls = ", ".join(f"{c['type']}.{c['member']}" for c in s.get("check_calls") or [])
        if s.get("operation") and s.get("operation_locations"):
            op, fop, at = s["operation"], s.get("fixture_operation") or {}, s["operation_locations"][0]
            out += ["", f"Protected operation (for offers): `{op['type']}.{op['member']}` taking `{op['operand']}`, "
                        f"verified at `{Path(at['file']).name}:{at['line']}` "
                        f"({'in a fix method' if at['where'] == 'fix' else 'in a method a fix method reaches'}"
                        + ("" if "outside_check" not in at else
                           f"; {'outside' if at['outside_check'] else 'inside'} the check, its argument "
                           f"{'carrying' if at['carries_checked'] else 'not carrying'} the checked value")
                        + f"); the fixture's: `{fop.get('type')}.{fop.get('member')}` taking `{fop.get('operand')}`. "
                        f"The check's calls: {calls or 'none'}."
                    + (f" Accepted by rule: {s['operation_rule']}." if s.get("operation_rule") in ACCEPTING else
                       f" Not accepted (rule: {s['operation_rule']})." if s.get("operation_rule") else
                       f" Operator review: {s['operation_review']}." if s.get("operation_review") else "")
                    + (f" Operator's decision: {s['operation_decision'].get('reason')}."
                       if s.get("operation_decision") else "")]
        elif s.get("operation"):          # an older record: the operation is the fixture's, never verified (S6-L09)
            op = s["operation"]
            out += ["", f"Protected operation (from the fixture; its verification in the source code was not "
                        f"recorded): `{op['type']}.{op['member']}` taking `{op['operand']}`. The check's calls: "
                        f"{calls or 'none'}."]
        if s.get("conditions"):
            out += ["", "Conditions (the agent's words): " + " ".join(s["conditions"].split())]
        if s.get("versions"):
            out += ["", "Versions: " + "; ".join(
                f"v{v['version']} " + ("not written" if not v["written"] else
                                       f"{v['error_kind']}" if v["error_kind"] else
                                       f"{v['forms_right']}/{v['forms_applicable']} forms, {v['pairs_right']} pairs")
                + ("" if v.get("kept") else " (not kept)") for v in s["versions"]) + "."]
        card, builtin = s.get("scorecard") or {}, s.get("builtin") or {}
        if card.get("forms") and builtin.get("forms"):
            kinds = list(card["forms"])
            out += ["", "✓ right, ✗ wrong; a form in parentheses is not applicable (shown, not counted).", "",
                    "| Rule | " + " | ".join(SHORT[k] for k in kinds) + " | Forms | Pairs |",
                    "|---|" + "---|" * len(kinds) + "---|---|"]
            for name, r in (("entry", card), ("built-in", builtin)):
                cells = [contrast._mark(r["forms"][k]["right"], r["forms"][k]["applicable"]) for k in kinds]
                out.append(f"| {name} | " + " | ".join(cells) +
                           f" | {r['forms_right']}/{r['forms_applicable']} | {r['pairs_right']}/{r['pairs_total']} |")
        nc = s.get("no_conditions") or {}
        if nc.get("ran"):
            changed = ", ".join(f"{k} {'right' if v['entry'] else 'wrong'} with, "
                                f"{'right' if v['no_conditions'] else 'wrong'} without"
                                for k, v in nc["forms_changed"].items())
            out += ["", "Without its prerequisites (a diagnostic, not a gate): "
                    + (f"{nc['scorecard']['forms_right']}/{nc['scorecard']['forms_applicable']} forms, "
                       f"{nc['scorecard']['pairs_right']}/{nc['scorecard']['pairs_total']} pairs; forms changed: "
                       + (changed or "none") + "; alerts changed: " + ("; ".join(nc["alerts_changed"]) or "none"))
                    + "."]
        a1 = (s.get("criteria") or {}).get("A1") or {}
        if a1.get("predictions"):
            out += ["", f"A1 evidence (QLCoder's rule on the public reference pair): with the entry "
                        f"{_verdicts(a1['predictions'])}; with the slot stubbed to none() "
                        f"{_verdicts(a1['removal'].get('without') or {})} (removal test: {a1['removal']['result']})."]
        for k, c in (s.get("criteria") or {}).items():
            if c["why"]:
                out.append(f"\n{k}: " + "; ".join(c["why"]) + ".")
    fits = _jsonl(root / "fits.jsonl")
    out += ["", "## Library fits", ""]
    if not fits:
        out.append("None frozen yet.")
    for f in fits:
        lib = json.loads((root / f"fit{f['fit']}" / "LIBRARY.json").read_text())
        cost = lib["cost"]
        out += [f"### {lib['name']}", "",
                f"Frozen {lib['frozen_at']}; LIBRARY.json SHA-256 `{f['library_sha256'][:16]}`, entries digest "
                f"`{(lib['entries_digest'] or '–')[:16]}`. Admitted: "
                + (", ".join(f"{e['source_cve']} ({e['pairs_completed']} pairs)" for e in lib["entries"]) or "none")
                + ". Rejected: " + (", ".join(r["source_cve"] for r in lib["rejected"]) or "none")
                + ". Missing (no decided attempt): " + (", ".join(lib["missing"]) or "none") + ".",
                f"Construction cost over {len(lib['attempts'])} attempts ({cost['invocations']} windows, "
                f"{len(cost['unresolved'])} with unknown usage): {cost['total']['output']} output and "
                f"{cost['total']['total']} total tokens.", ""]
    return "\n".join(out) + "\n"


# -- the scratch control (protocol §4) -------------------------------------------------------------------------------

def scratch(seed_run: str, factored: Path, run_id: str, *, paths: LwtPaths, make_target: Callable = Target,
            prepare: Callable = prepare_contrasts, make_host: Callable = Host,
            make_place: Callable = scratch_placer) -> dict:
    """A fresh rule for a target (SEED_RUN's CVE) from its own public fix: its own lift, contrasts and host (step 1),
    then the draft from FACTORED's slot and two repair rounds (steps 3 and 4), no admission gate and nothing stored
    in the library. FACTORED is the target's factored query (lwt.stage6.factor); SEED_RUN's QLCoder run need not have
    accepted a query (a rejected run's last compiling query is factored too). Public inputs only. Writes
    runs/<RUN_ID>/scratch_summary.json and the rule under runs/<RUN_ID>/out/scratch/ (entry.qll, conditions.txt and
    slot.qll, the installer's library). A lift that is unusable is lifted again once (`prepare_fixture`); if both are,
    the draft is the rule and no repair runs. "lift_run" is the first lift; "runs" lists every run to charge."""
    t = make_target(seed_run, run_id, stage=SCRATCH_STAGE, condition=CONDITION, seed_query=factored, public_only=True,
                    require_accepted=False, retrieval=False)
    rec: dict[str, Any] = {"run_id": run_id, "seed_run": seed_run, "cve": t.cve, "harness": t.harness,
                           "model": t.model, "code": t.code, "factored": str(factored),
                           "factored_sha256": file_sha256(t.seed), "lift_run": lift_run(run_id, 1), "stopped": None,
                           "invocations": t.invocations, "windows": [], "lifts": []}
    try:
        pre = rec["fixture"] = prepare_fixture(t.cve, run_id, paths=paths, prepare=prepare,
                                               place=make_place(paths, t.cve), lifts=rec["lifts"])
        host = make_host(t.runner, paths.runs / pre["lift_run"], t.seed, pre.get("dropped") or ()) \
            if pre["usable"] else None
        w = write_entry(ws=t.ws, out=t.out / "entry", query=t.seed,
                        fill={"cve": t.cve, "repository": t.fill["repository"]}, ask=checked_ask(t, rec["windows"]),
                        host=host)
        rec["versions"] = [{k: v for k, v in x.items() if k != "code"} for x in w["versions"]]
        final = w["final"]
        rec["why"] = w["why"]
        if final is not None:
            rule = t.out / "scratch"
            rule.mkdir(parents=True)
            (rule / "entry.qll").write_text(final["code"])
            (rule / "conditions.txt").write_text(final["conditions"] + "\n")
            (rule / "slot.qll").write_text(slot_library(final["code"]))
            rec["rule"] = {"dir": str(rule), "problems": final["problems"], "version": final["version"],
                           "scorecard": scorecard(final["row"]),
                           **{f"{n}_sha256": file_sha256(rule / n) for n in ("entry.qll", "conditions.txt", "slot.qll")}}
    except RuntimeError as e:                   # a window's stop: budget, rate limit, isolation
        rec["stopped"] = str(e)
    except BaseException as e:                  # the operator's stop: its runs and usage are recorded, then it stops
        rec["stopped"] = f"operator stop ({type(e).__name__}): {e}"
        _finish_scratch(rec, t.run_dir, run_id, paths)
        raise
    return _finish_scratch(rec, t.run_dir, run_id, paths)


def _finish_scratch(rec: dict, run_dir: Path, run_id: str, paths: LwtPaths) -> dict:
    """Scratch's summary: every run it started (both lifts if there were two, and its own) with their ledger usage,
    written to RUN_DIR/scratch_summary.json (review S6-L03)."""
    rec["lift_runs"] = [r for r in (lift_run(run_id, n) for n in range(1, LIFTS + 1)) if (paths.runs / r).is_dir()]
    rec["runs"] = [*rec["lift_runs"], run_id]          # every run to charge: both lifts if there were two
    rec["tokens"] = tokens(paths, rec["runs"])
    _write(run_dir / "scratch_summary.json", rec)
    return rec


def main(argv: list[str] | None = None) -> int:
    from lwt.process import stop_on_signals
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("build")
    p.add_argument("--cve", required=True)
    p.add_argument("--fit", type=int, required=True)
    p.add_argument("--batch", default="main")
    p = sub.add_parser("freeze")
    p.add_argument("--fit", type=int, required=True)
    p.add_argument("--batch", default="main")
    p = sub.add_parser("report")
    p.add_argument("--batch", default="main")
    p = sub.add_parser("scratch")
    p.add_argument("--seed-run", required=True)
    p.add_argument("--factored", type=Path, required=True)
    p.add_argument("--run-id", required=True)
    args = ap.parse_args(argv)
    paths = LwtPaths.from_env()
    stop_on_signals()
    if args.cmd == "build":
        s = build_entry(args.cve, args.fit, paths=paths, batch=args.batch)
        print(json.dumps({k: s[k] for k in ("attempt", "admitted", "why")}, indent=1))
    elif args.cmd == "freeze":
        lib = freeze_fit(args.fit, paths=paths, batch=args.batch)
        print(json.dumps({k: lib[k] for k in ("name", "entries_digest", "library_sha256", "missing")}, indent=1))
    elif args.cmd == "report":
        path = REPORT if args.batch == "main" else REPORT.with_name(f"library-{args.batch}.md")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(report(paths=paths, batch=args.batch))
        print(path)
    else:
        r = scratch(args.seed_run, args.factored.resolve(), args.run_id, paths=paths)
        print(json.dumps({k: r.get(k) for k in ("run_id", "stopped", "why", "rule")}, indent=1, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())
