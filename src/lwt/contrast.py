"""Contrast programs for a protection rule (D-064): lift a small program from a CVE's fix, expand it mechanically
into forms that keep or break the fix, build one database, and score protection slots on it.

    python -m lwt.contrast lift --cve CVE [--run-id ID]      one agent window (prompts/memory/lift_fixture.md)
    python -m lwt.contrast expand --run RUN                  the forms, their tree, the pair table, the host query
    python -m lwt.contrast build --run RUN                   one CodeQL database, and the reach check
    python -m lwt.contrast score --run RUN --query Q [--query Q ...] [--arms both,builtin]
    python -m lwt.contrast report --run RUN [--run RUN ...] --out FILE

**Lifting.** One window of the configured Claude Code model, through lwt.harness, in runs/<RUN>/work. It sees the
CVE's fix diff (fix.cve.diff, as fix.diff) and the changed method as the fixed version has it, and writes
`BaseFixture.java`: a standalone, JDK-only program with markers (`/*@SOURCE*/` before the input parameter,
`/*@CHECK_BEGIN*/`/`/*@CHECK_END*/` around the fix's check, `/*@SINK*/` on the protected operation, `/*@DECOY*/`
on a second value of the checked value's type, optional `/*@PRECOND_BEGIN*/`/`/*@PRECOND_END*/`). The file is
copied out of the workspace (runs/<RUN>/fixture/) when the window ends; the expansion reads only that copy. The lift
records the fix the expansion grounds it in (`fix_record`): the changed methods in both public versions.

**Grounding** (reviews S6-005, S6-C02, S6-C13). Expected outcomes come from the fix and the edit, never from the
lifter's word. The lift records the fix's methods (upstream's fix methods, fix_info, or the subject's target) with
their text in both public versions, the vulnerable and the fixed tree (`fix_record`), and only those methods count,
whatever else the patch changes. Each is compared as statement units of tokens (literals kept, comments and layout
left out). A lift is used only if, in one of these methods: (a) the fixture's check is code the fix adds there: its
statements and condition token for token, followed by the same reaction (a throw where the fix throws, a return
where it returns, ...), where only a thrown exception may be replaced, type and arguments, as the prompt's
project-to-JDK substitution allows; the fixture's entry method may have another name; (b) the protected operation
and its preparation are the same before and after the fix: no statement of the method before the fix that mentions
a variable the check or the protected operand depends on (through the fixed method's assignments) is gone after it,
moved statements aside, so the fixture without its check is the method before the fix; (c) every computation
outside the check that feeds it and that the fix adds is the fix's statement, token for token, and so is an
assignment the fix adds to the input, where an unmodified copy of the input with its type (`String fileName =
entryName;`) is the input under the project's name and stands for the project's declaration of it, if that
declaration is a plain acquisition of project state the fixture does not model (`fileHeader.getFileName()`), not a
transformation (`value.trim()`) (S6-C16); (d) a project class the check uses is carried as a class nested in the
fixture whose members are copies, token for token, of that class's members in the fixed tree (a dependency's class,
whose source is not there, cannot be checked). Otherwise the manifest records why and no form is made. Limitation,
kept by decision (22 Nov): the lifting prompt asks for JDK-only code and shows no helper's source, so model lifts
carry no helper and a check that calls one is not grounded; among the construction subjects only CVE-2023-37460's
check calls one (plexus-utils' StringUtils.isEmpty), and its lift is refused anyway, its fix rewriting the write.
Limitation, accepted by decision (22 Nov): only the fix's methods count, as upstream's fix_info lists them, so a
check the patch adds in another method is refused even when it is sound (zt-zip's BackslashUnpacker), and a change
the fix makes to the operation in another method is not seen.

**Forms** (the expansion knows nothing of the bug type). Each is the fixture with one textual edit, renamed
`CaseNN`, in one source tree; a helper class, if any, is `CaseNNHelper`. Keep the fix (no marked operation may
alert): BASE_FIXED, RENAME (the entry method's locals and parameters renamed), HELPER_BOOL (the condition moved into
a static boolean method of the helper class; the call site keeps the reaction: `if (!CaseNNHelper.ok(..)) throw
...`), HELPER_VOID (the whole check moved into a static void method). Break it (the operation must alert):
BASE_VULN (check removed), WRONG_VALUE (the check applied to the decoy, which must not depend on the input),
IGNORED_RESULT (the verdict computed and dropped; only for a check that acts through a condition, and only if the
code that still runs neither throws nor calls anything outside a list of JDK operations, by resolved signature, that
do not reject a value: `still_rejects`, `dropped_rejects`), AFTER_SINK (check moved after the operation). WRONG_VALUE is applicable only if the check on the decoy reads nothing derived from the input and,
run on the decoy with neutral arguments, accepts it (`decoy_rejected`; review S6-C03). TWO_SINKS keeps the fix and adds an unchecked copy of the
operation before the check: by line, the copy must alert and the original must not. MISSING_PRECOND (the marked
step removed) is generated when a step is marked but is never applicable: its outcome would rest on the lifter's
claim. Applicability is decided here, before any rule is scored (review S6-006): every form gets `applicable` and
`why` (its grounds, or why it cannot be made: an edit that is not mechanical, javac rejecting it). The pair table,
frozen with the manifest, pairs BASE_FIXED with each applicable broken form, its broken twin.

**Scoring** (reviews S6-002, S6-005, S6-C01). One host query per fixture database, written at expansion and never
changed: taint from each form's input parameter to the protected operand of its marked operations, with the slot
(`ContainmentGuard.qll`'s `isContainmentGuarded`, lwt.components) as the only barrier. Each marked operation stands
alone on its line with one use of the input; the marked call is the call the statement consists of, and its
protected operand is the argument of that call that contains the use, bound by its exact source span. A fixture
whose input reaches the marked call only through its receiver, or whose statement is no call, is refused. A rule is
scored by putting the host query beside its slot, in a copy of its pack; the pack's own query is not run here (its
sources model the project's API, which a JDK-only program does not have). An alert counts for an operand when its
terminal location (the last code-flow step of a path result, else the result's location) is exactly the operand's
span. The reach check runs the host query with an empty slot (`none()`): every marked operand must alert, or the
fixture is unusable and nothing is scored on it. A form is right when each of its marked operands alerts exactly
when it must; admission needs every applicable form right and a complete pair the built-in rule does not complete.
Errors are errors, never silence.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, replace
from datetime import datetime
from difflib import SequenceMatcher
from pathlib import Path
from typing import NamedTuple

import yaml

from lwt.config import REPO_ROOT, LwtPaths, load_project_config
from lwt.provenance import file_sha256, tree_digest

PROMPT = REPO_ROOT / "prompts" / "memory" / "lift_fixture.md"
# The lifting prompt's version (S6-C04): v1 and v2, kept in prompts/memory/history/, gave the first and second draws
# a file-system example; v3 shows only schematic placeholders; v4 (Stage 6 library, review S6-L02) also shows up to
# three methods the changed method reaches that read or write files, and asks for one of those calls as the operation;
# v5 (S6-C18) says the program will be compiled and run with neutral inputs, as expansion and the label gate do.
PROMPT_VERSION = "v5"
HARNESS, MODEL, STAGE = "claude-code", "claude-sonnet-5-5", "stage6-contrast"
BASE = "BaseFixture"
KEEP = ("BASE_FIXED", "RENAME", "HELPER_BOOL", "HELPER_VOID")
BREAK = ("BASE_VULN", "WRONG_VALUE", "IGNORED_RESULT", "AFTER_SINK", "MISSING_PRECOND", "HELPER_BOOL_IGNORED",
         "HELPER_VOID_AFTER")
KINDS = (*KEEP, *BREAK[:5], "TWO_SINKS", *BREAK[5:])  # class numbers: the forms added later come last
TWIN = {**{k: "BASE_FIXED" for k in BREAK[:5]},      # a broken form -> the safe form it is the broken twin of
        "HELPER_BOOL_IGNORED": "HELPER_BOOL", "HELPER_VOID_AFTER": "HELPER_VOID"}
MARKERS = ("SOURCE", "CHECK_BEGIN", "CHECK_END", "SINK", "DECOY", "PRECOND_BEGIN", "PRECOND_END")
COPY = "SINK_COPY"                                  # TWO_SINKS's unguarded copy, marked during expansion only
EMPTY_SLOT = ("import java\nimport semmle.code.java.dataflow.DataFlow\n\n"
              "predicate isContainmentGuarded(DataFlow::Node node) { none() }\n")


class FixtureError(ValueError):
    """A lifted fixture that the expansion cannot read."""


class Skip(Exception):
    """An edit that cannot be applied mechanically; the message says why."""


# -- Java text, by position: comments and literals blanked ----------------------------------------------------------

_MARKER = re.compile(r"/\*@([A-Z_0-9]+)\*/")
_IDENT = re.compile(r"(?<![\w$.])[A-Za-z_$][\w$]*")
_DECL = re.compile(r"(?<![\w$.])((?:[A-Za-z_$][\w$]*\.)*[A-Za-z_$][\w$]*(?:\s*<[^;{}()=]*>)?(?:\s*\[\s*\])*)"
                   r"\s+([A-Za-z_$][\w$]*)\s*(?=[=;:,)])")
_NOT_TYPES = frozenset("return throw new else case yield assert instanceof package import class extends implements "
                       "throws goto do try finally default break continue".split())
_KEYWORDS = _NOT_TYPES | frozenset("abstract boolean byte catch char const double enum final float for if int "
                                   "interface long native private protected public short static strictfp super "
                                   "switch synchronized this transient void volatile while true false null".split())


def mask(text: str, literals: bool = False) -> str:
    """TEXT with comments and string and character literals blanked (with LITERALS, comments only), newlines and
    positions kept."""
    out, i, n = list(text), 0, len(text)
    while i < n:
        if text.startswith("//", i):
            j = text.find("\n", i)
            j = n if j < 0 else j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
        elif text.startswith('"""', i):
            j = text.find('"""', i + 3)
            j = n if j < 0 else j + 3
            if literals:
                i = j
                continue
        elif text[i] in "\"'":
            j = i + 1
            while j < n and text[j] not in (text[i], "\n"):
                j += 2 if text[j] == "\\" else 1
            j += 1
            if literals:
                i = j
                continue
        else:
            i += 1
            continue
        for k in range(i, min(j, n)):
            if out[k] != "\n":
                out[k] = " "
        i = j
    return "".join(out)


def close(masked: str, i: int) -> int:
    """The index of the bracket that closes the one at I."""
    depth = 0
    for j in range(i, len(masked)):
        if masked[j] in "({[":
            depth += 1
        elif masked[j] in ")}]":
            depth -= 1
            if depth == 0:
                return j
    raise FixtureError(f"unbalanced {masked[i]!r}")


def names_used(masked: str) -> list[str]:
    """Identifiers in MASKED, in order of first use, except members (after a dot) and keywords."""
    return list(dict.fromkeys(m.group(0) for m in _IDENT.finditer(masked) if m.group(0) not in _KEYWORDS))


def declarations(masked: str) -> dict[str, str]:
    """Declared variable -> its type, for every `Type name` followed by `=`, `;`, `:`, `,` or `)` in MASKED."""
    out: dict[str, str] = {}
    for m in _DECL.finditer(masked):
        typ, name = re.sub(r"\s+", "", m.group(1)), m.group(2)
        if typ not in _NOT_TYPES and name not in _KEYWORDS:
            out.setdefault(name, typ)
    return out


def rename(text: str, mapping: Mapping[str, str], lo: int = 0, hi: int | None = None) -> tuple[str, int]:
    """TEXT with each identifier of MAPPING, as code (not in a comment or literal, not after a dot), replaced
    between offsets LO and HI; with the number of replacements."""
    masked = mask(text)
    spans = [m.span() for m in _IDENT.finditer(masked, lo, len(text) if hi is None else hi) if m.group(0) in mapping]
    for a, b in reversed(spans):
        text = text[:a] + mapping[text[a:b]] + text[b:]
    return text, len(spans)


_CALL = re.compile(r"[A-Za-z_$][\w$]*\s*(?:<[^<>()]*>\s*)?\(")
_NOT_CALLS = frozenset("if while for switch catch synchronized return throw".split())


def calls(masked: str, kept: str | None = None) -> list[tuple[int, int, list[tuple[int, int]]]]:
    """Each call on MASKED (a method or constructor: a name before its parenthesis), in the order of the
    parentheses: (its opening parenthesis, its closing parenthesis, its arguments' spans), spans 0-based and
    end-exclusive, surrounding blanks left out. MASKED finds the delimiters; KEPT, the same text with its literals
    kept (`mask(text, literals=True)`), trims each argument, so that a literal at its edge stays in it (S6-C08)."""
    kept = masked if kept is None else kept
    out = []
    for m in _CALL.finditer(masked):
        if re.match(r"[A-Za-z_$][\w$]*", m.group(0)).group(0) in _NOT_CALLS:
            continue
        open_ = m.end() - 1
        end, args, depth, start = close(masked, open_), [], 0, open_ + 1
        for i in range(open_ + 1, end + 1):
            if i == end or (masked[i] == "," and depth == 0):
                seg = kept[start:i]
                if seg.strip():
                    args.append((start + len(seg) - len(seg.lstrip()), start + len(seg.rstrip())))
                start = i + 1
            elif masked[i] in "([{":
                depth += 1
            elif masked[i] in ")]}":
                depth -= 1
        out.append((open_, end, args))
    return out


def marked_call(masked: str, kept: str | None = None) -> tuple[int, int, list[tuple[int, int]]] | None:
    """The call a statement line MASKED consists of (S6-C01): the call outside every parenthesis whose closing
    parenthesis ends the statement, as `operation(..)` in `operation(..);` or in `a.b(..).operation(..);`. None if
    the statement is not a call."""
    end = masked.rfind(";")
    for open_, close_, args in calls(masked, kept):
        if masked.count("(", 0, open_) == masked.count(")", 0, open_) and not masked[close_ + 1:end].strip():
            return open_, close_, args
    return None


def _depth(masked: str, i: int) -> int:
    return masked.count("{", 0, i) - masked.count("}", 0, i)


def split_if(raw: str) -> tuple[str, str, str] | None:
    """(statements before, condition, reaction) of a check `[statements] if (condition) reaction` with nothing
    after it; None for any other form (no if, several, an else, statements after it)."""
    m = mask(raw)
    ifs = [x for x in re.finditer(r"\bif\s*\(", m) if _depth(m, x.start()) == 0]
    if len(ifs) != 1:
        return None
    start, cond_open = ifs[0].start(), ifs[0].end() - 1
    cond_close = close(m, cond_open)
    j = cond_close + 1
    while j < len(m) and m[j].isspace():
        j += 1
    end = close(m, j) + 1 if m[j:j + 1] == "{" else m.find(";", j) + 1
    if end <= j or m[end:].strip():
        return None
    return raw[:start], raw[cond_open + 1:cond_close], raw[j:end]


def input_dependent(fx: "Fixture", upto: int | None = None) -> set[str]:
    """The entry method's variables whose value may depend on the input, as far as text shows: the input, and every
    variable declared or assigned from one of them before line UPTO (0-based; by default the check's first line),
    a closure. Statements are read whole, however many lines they span (S6-C03: `String alias =\n value;`)."""
    statements = mask("\n".join(fx.lines[fx.first:fx.check[0] if upto is None else upto])).split(";")
    out, grew = {fx.source}, True
    while grew:
        grew = False
        for st in statements:
            for m in re.finditer(r"(?<![\w$.])([A-Za-z_$][\w$]*)\s*(?:\+|-)?=(?!=)([^;]*)", st):
                if m.group(1) not in out and out & set(names_used(m.group(2))):
                    out.add(m.group(1))
                    grew = True
    return out


_LTOKEN = re.compile(r'"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'|[A-Za-z_$][\w$]*|\d[\w.]*|&&|\|\||[=!<>]=|\S')
_VARIABLE = re.compile(r"[a-z_$][\w$]*")


def tokens(text: str) -> list[str]:
    """TEXT's code tokens, string and character literals kept whole and comments left out: layout does not count."""
    return _LTOKEN.findall(mask(text, literals=True))


def units(toks: Sequence[str]) -> list[tuple[str, ...]]:
    """TOKS as statement units, each ending at a `;` outside parentheses or at a brace: a for header stays whole."""
    out, cur, depth = [], [], 0
    for t in toks:
        cur.append(t)
        depth += (t == "(") - (t == ")")
        if depth == 0 and t in (";", "{", "}"):
            out.append(tuple(cur))
            cur = []
    return out + ([tuple(cur)] if cur else [])


def _variables(toks: Sequence[str]) -> set[str]:
    """The variables and fields TOKS mentions, by Java's naming convention: identifiers that start in lower case,
    are no keywords, and are neither members (after a dot) nor called (before a parenthesis)."""
    return {t for i, t in enumerate(toks) if _VARIABLE.fullmatch(t) and t not in _KEYWORDS and t != "var"
            and (i == 0 or toks[i - 1] != ".") and toks[i + 1:i + 2] != ("(",)}


def _assigned(unit: Sequence[str]) -> list[tuple[str, set[str]]]:
    """(variable, the variables its new value reads) for each assignment in UNIT: `x = e`, `x op= e` (which also
    reads x) and an enhanced for's `T x : e`."""
    out = []
    for i, t in enumerate(unit):
        if not _VARIABLE.fullmatch(t) or t in _KEYWORDS or (i and unit[i - 1] == "."):
            continue
        if unit[i + 1:i + 2] == ("=",):
            out.append((t, _variables(unit[i + 2:])))
        elif len(unit) > i + 2 and unit[i + 1] in ("+", "-", "*", "/", "%", "&", "|", "^") and unit[i + 2] == "=":
            out.append((t, _variables(unit[i + 3:]) | {t}))
        elif unit[i + 1:i + 2] == (":",) and unit[:1] == ("for",):
            out.append((t, _variables(unit[i + 2:])))
    return out


def _new_units(before: Sequence[str], after: Sequence[str]) -> list[bool]:
    """For each statement unit of AFTER (tokens), whether the fix added it there: not matched, in order, to a unit
    of BEFORE. A unit the fix moved counts as added where it now stands."""
    new = [True] * len(units(after))
    for op, _, _, j1, j2 in SequenceMatcher(None, units(before), units(after), autojunk=False).get_opcodes():
        if op == "equal":
            new[j1:j2] = [False] * (j2 - j1)
    return new


def _statements(toks: Sequence[str]) -> list[list[str]]:
    """TOKS, a statement or a block, as its top-level statements (a block's braces dropped)."""
    toks = list(toks[1:-1]) if toks[:1] == ["{"] and toks[-1:] == ["}"] else list(toks)
    out, cur, depth = [], [], 0
    for t in toks:
        cur.append(t)
        depth += (t in ("(", "[", "{")) - (t in (")", "]", "}"))
        if (t == ";" or t == "}") and depth == 0:
            out.append(cur)
            cur = []
    return out + ([cur] if cur else [])


def _same_reaction(fixture: Sequence[str], patch: Sequence[str]) -> bool:
    """Whether the fixture's reaction is the fix's: the same statements, token for token, except that a thrown
    exception (`throw new T(..)`) may be replaced as a whole, type and arguments (the documented substitution of a
    project exception by a JDK one)."""
    fs, ps = _statements(fixture), _statements(patch)
    return len(fs) == len(ps) and all(f == p or (f[:2] == ["throw", "new"] and p[:2] == ["throw", "new"])
                                      for f, p in zip(fs, ps))


def _patch_reaction(rest: Sequence[str]) -> list[str]:
    """The statement or block that starts REST, the fix's tokens after a matched `if (..)`."""
    depth = 0
    for i, t in enumerate(rest):
        depth += (t in ("(", "[", "{")) - (t in (")", "]", "}"))
        if (rest[0] == "{" and t == "}" and depth == 0) or (rest[0] != "{" and t == ";" and depth == 0):
            return list(rest[:i + 1])
    return list(rest)


def _class_body(text: str, name: str) -> tuple[int, int] | None:
    """The offsets of the braces around the body of class NAME declared in TEXT, if it is."""
    masked = mask(text)
    m = re.search(rf"\bclass\s+{re.escape(name)}\b[^{{]*\{{", masked)
    return None if m is None else (m.end() - 1, close(masked, m.end() - 1))


def nested_classes(fx: "Fixture") -> dict[str, str]:
    """Name -> body text of each class declared inside the fixture's class: a project helper the fixture carries."""
    masked = mask(fx.text)
    out = {}
    for m in re.finditer(r"\bclass\s+([A-Za-z_$][\w$]*)", masked):
        if m.group(1) != fx.cls and (body := _class_body(fx.text, m.group(1))):
            out[m.group(1)] = fx.text[body[0] + 1:body[1]]
    return out


def _members(body: str) -> list[tuple[str, ...]]:
    """A class body's members (fields, methods, nested types), each as its tokens, annotations included."""
    out, cur, depth = [], [], 0
    for t in tokens(body):
        cur.append(t)
        depth += (t == "{") - (t == "}")
        if depth == 0 and t in (";", "}"):
            out.append(tuple(cur))
            cur = []
    return out


def _pinned_copy(name: str, body: str, fix: Mapping, method: Mapping) -> str | None:
    """Why the fixture's class NAME (BODY) is not a copy of the project's class of that name in the fixed version
    (S6-C13): each of its members must be one of that class's members, token for token. The class is looked up in
    the fixed tree, preferring the one the fix method's file imports; None if the copy holds."""
    root = Path(fix["fixed_root"]) if fix.get("fixed_root") else None
    found = sorted(p for p in root.rglob(f"{name}.java") if "/test/" not in str(p)) if root else []
    if len(found) > 1:
        imports = re.findall(r"^\s*import\s+([\w.]+)\s*;", (root / method["file"]).read_text(), re.M)
        found = [p for p in found if any(str(p).endswith("/" + i.replace(".", "/") + ".java") for i in imports)]
    if len(found) != 1:
        return (f"the check uses {name}, a class the fixture carries, and the fixed version's tree has "
                + (f"{len(found)} sources of it" if found else "no source of it (a dependency's code is not there)")
                + ": the copy cannot be checked against the pinned version")
    pinned = found[0].read_text()
    braces = _class_body(pinned, name)
    theirs = set(_members(pinned[braces[0] + 1:braces[1]])) if braces else set()
    if other := [m for m in _members(body) if m not in theirs]:
        return (f"the fixture's {name} is not the project's: `{' '.join(other[0])[:120]}` is not a member of "
                f"{found[0].relative_to(root)}")
    return None


class Grounds(NamedTuple):
    """grounding's result: why not (None if grounded), the fix method the check is a change of, and the fixture's
    lines before its check that make an assignment to the input the fix adds, which BASE_VULN removes with the check
    (S6-C15; None if the added occurrence cannot be removed by lines alone, `_restore`)."""
    why: str | None
    method: str | None = None
    restore: tuple[int, ...] | None = ()


def _assigns_input(unit: Sequence[str], source: str) -> bool:
    """Whether UNIT assigns SOURCE without declaring it (a declaration is how the project obtains the input)."""
    return any(n == source for n, _ in _assigned(unit)) and source not in declarations(mask(" ".join(unit)))


def _input_copies(fx: "Fixture") -> dict[str, tuple[str, ...]]:
    """The fixture's unmodified copies of the input before its check, by name, as statement units: a declaration with
    the input's type whose value is the input itself (`String fileName = entryName;`), made before any assignment to
    the input. Such a copy is the input under the project's name (S6-C16)."""
    typ = declarations(fx.method_masked(fx.check)).get(fx.source, "")
    out: dict[str, tuple[str, ...]] = {}
    for u in units(tokens("\n".join(fx.lines[fx.first:fx.check[0]]))):
        if _assigns_input(u, fx.source):
            break                                  # the input transformed: a later copy is not a copy of the input
        body = tuple(t for t in u if t != "final")
        if len(body) >= 5 and body[-3:] == ("=", fx.source, ";") and "".join(body[:-4]) == typ:
            out[body[-4]] = u
    return out


def _acquires(unit: Sequence[str], name: str, modelled: Mapping[str, str]) -> bool:
    """Whether UNIT declares NAME by a plain acquisition: `T name = v;`, `v.field` or `v.getter()`, where v is not a
    variable the fixture models (zip4j's `String fileName = fileHeader.getFileName();`): no transformation of a value
    the fixture has (round 5's `String normalized = value.trim();` is one)."""
    toks = list(unit)
    if name not in declarations(mask(" ".join(toks))) or toks[-1:] != [";"] or "=" not in toks:
        return False
    init = toks[toks.index("=") + 1:-1]
    return (len(init) in (1, 3, 5) and bool(_VARIABLE.fullmatch(init[0])) and init[0] not in modelled
            and init[0] not in _KEYWORDS and (len(init) == 1 or init[1] == "." and len(init) == 3
                                              or init[1] == "." and init[3:] == ["(", ")"]))


def _acquired_copies(fx: "Fixture", after: list[str]) -> dict[str, tuple[str, ...]]:
    """The fixture's copies of the input (`_input_copies`) whose variable the fixed method declares by a plain
    acquisition (`_acquires`): only these are the input under the project's name (S6-C16, round 5)."""
    modelled = declarations(fx.method_masked())
    return {n: u for n, u in _input_copies(fx).items() if any(_acquires(v, n, modelled) for v in units(after))}


def _restore(fx: "Fixture", before: list[str], after: list[str]) -> tuple[int, ...] | None:
    """The fixture's lines before its check that make an assignment to the input which the fix adds (S6-C15), for
    BASE_VULN to remove: every occurrence there of an assignment the method before the fix never makes. None if the
    added occurrence cannot be removed by lines alone: if one spans lines, or if the method before the fix makes the
    same assignment too, so that the added occurrence cannot be told from the historical one (S6-C15, round 4) --
    unless the fixture makes it before its check exactly as often as the method before the fix makes it: those are
    kept, and the added occurrences go with the check (round 5)."""
    names = {fx.source, *_acquired_copies(fx, after)}
    old = Counter(units(before))
    fresh = Counter(u for u in units(after) if any(_assigns_input(u, n) for n in names)) - old
    lines: list[int] = []
    prepared = units(tokens("\n".join(fx.lines[fx.first:fx.check[0]])))
    for unit in fresh:
        on_one = [i for i in range(fx.first, fx.check[0]) if tuple(tokens(fx.lines[i])) == unit]
        if old[unit]:                 # made before the fix too: BASE_VULN keeps exactly as many, all before the check
            if prepared.count(unit) != old[unit]:
                return None
            continue
        if len(on_one) != prepared.count(unit):
            return None
        lines += on_one
    return tuple(sorted(lines))


def grounding(fx: "Fixture", fix: Mapping) -> Grounds:
    """Whether the fixture's expected outcomes are grounded in the fix (module docstring), one of whose methods, FIX's
    "methods" with their texts before and after the fix (`fix_record`), must hold its check as an added change."""
    region = fx.region(*fx.check)
    parts = split_if(region)
    head = tokens(f"{parts[0]}\nif ({parts[1]})") if parts else tokens(region)
    if not head:
        return Grounds("the check is empty")
    reaction = tokens(parts[2]) if parts else []
    found = []
    for m in fix["methods"]:
        before, after = tokens(m["vulnerable_text"] or ""), tokens(m["fixed_text"])
        new = [flag for u, flag in zip(units(after), _new_units(before, after)) for _ in u]
        at = next((i for i in range(len(after) - len(head) + 1) if after[i:i + len(head)] == head
                   and all(new[i:i + len(head)]) and (parts is None or _same_reaction(
                       reaction, _patch_reaction(after[i + len(head):])))), None)
        if at is not None:
            found.append((m, before, after))
    if not found:
        return Grounds("the fixture's check is not code the fix adds inside one of its methods ("
                       + "; ".join(m["where"] for m in fix["methods"]) + "): its statements, condition (literals "
                       "included) and reaction, up to the thrown exception, must be the fix's")
    whys = [_same_program(fx, fix, m, before, after, head) for m, before, after in found]
    for (m, before, after), why in zip(found, whys):
        if why is None:
            return Grounds(None, m["where"], _restore(fx, before, after))
    return Grounds(whys[0])


def _same_program(fx: "Fixture", fix: Mapping, method: Mapping, before: list[str], after: list[str],
                  head: list[str]) -> str | None:
    """Why the fixture without its check would not be METHOD before the fix (review S6-C13: the protected operation
    and its preparation compared across the two versions, nothing else), or its check not the fix's; None if it
    would."""
    # The variables the check and the protected operand read, and, through the fixed method's assignments, every
    # variable those are computed from. A statement of the method before the fix that mentions one of them and is
    # gone after it (moved statements stay) means the fix changed the operation or its preparation, not only added
    # a check.
    start, end = marked_call(mask(fx.lines[fx.sink]), mask(fx.lines[fx.sink], literals=True))[2][fx.operand]
    deps = _variables(head) | _variables(tokens(fx.lines[fx.sink][start:end]))
    assigned = [a for u in units(after) for a in _assigned(u)]
    while grown := {v for name, reads in assigned if name in deps for v in reads} - deps:
        deps |= grown
    lost = Counter(units(before)) - Counter(units(after))
    for u in units(before):
        if lost[u] and (hit := sorted(_variables(u) & deps)):
            return (f"the fix also rewrites or removes `{' '.join(u)[:120]}` in {method['where']}, which uses "
                    f"{hit[0]}, a value the check or the protected operation depends on: without its check the "
                    "fixture would not be the method before the fix")
    added = [u for u, flag in zip(units(after), _new_units(before, after)) if flag]
    # An assignment the fix adds to the input itself (`value = value.trim()`) changes what the check sees: the
    # fixture must make it too, before or inside its check. A declaration of the input's name is how the project
    # obtains the input, which the fixture takes as a parameter; an unmodified copy of it is the input too.
    copies = _acquired_copies(fx, after)
    names = {fx.source, *copies}
    to_input = lambda us: [u for u in us if any(_assigns_input(u, n) for n in names)]        # noqa: E731
    ours = units(tokens("\n".join(fx.lines[fx.first:fx.check[1]])))
    if missing := [u for u in to_input(added) if u not in to_input(ours)]:
        return f"the fix assigns the input, `{' '.join(missing[0])}`, and the fixture does not"
    # The computations outside the check that feed it, where the fix adds them, must be the fix's too. An unmodified
    # copy of the input stands for the project's own declaration of that variable (S6-C16: `String fileName =
    # entryName;` for zip4j's `String fileName = fileHeader.getFileName();`); every other definition of it, a
    # transformation of the input included, must be the fix's token for token.
    outside = declarations(fx.method_masked(fx.check))
    before_check = units(tokens("\n".join(fx.lines[fx.first:fx.check[0]])))
    defs = lambda us, name: sorted(u for u in us if any(n == name for n, _ in _assigned(u)))   # noqa: E731
    parts = split_if(fx.region(*fx.check))
    todo = [n for n in names_used(mask(parts[0] + parts[1] if parts else fx.region(*fx.check))) if n in outside]
    seen = set()
    while todo:
        name = todo.pop()
        if name in seen or name == fx.source:
            continue
        seen.add(name)
        if theirs := defs(added, name):
            mine = defs(before_check, name)
            if name in copies:
                modelled = declarations(fx.method_masked())
                mine = [u for u in mine if u != copies[name]]
                theirs = [u for u in theirs if not _acquires(u, name, modelled)]
            if mine != theirs:
                show = lambda ds: "; ".join(" ".join(d) for d in ds) or "nothing (a parameter)"   # noqa: E731
                return f"the fix computes {name} as `{show(theirs)}`, the fixture as `{show(mine)}`"
            todo += [n for d in theirs for n in names_used(mask(" ".join(d))) if n in outside]
    # A project class the check uses must come with its own code, copied from the fixed version (S6-C13).
    for name, body in nested_classes(fx).items():
        if name in head and (why := _pinned_copy(name, body, fix, method)):
            return why
    return None


# -- the lifted fixture ------------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class Fixture:
    lines: tuple[str, ...]          # the lifted file, markers included (a package line removed)
    cls: str                        # its class
    method: str                     # the entry method: the one whose parameter is the input
    first: int                      # 0-based lines of the entry method: its name ... its closing brace
    last: int
    source: str                     # the input parameter
    check: tuple[int, int]          # 0-based lines of CHECK_BEGIN and CHECK_END
    sink: int                       # 0-based line of the protected operation
    decoy: str | None               # the decoy variable, if its line declares one
    precond: tuple[int, int] | None
    checked: str | None             # the variable both the check and the operation use, if exactly one
    why_no_checked: str | None = None
    operand: int | None = None      # which argument of the marked call is the protected operand
    restore: tuple[int, ...] | None = ()   # lines BASE_VULN also removes (grounding's restore; S6-C15)

    @property
    def text(self) -> str:
        return "\n".join(self.lines)

    def region(self, lo: int, hi: int) -> str:
        """The lines strictly between marker lines LO and HI."""
        return "\n".join(self.lines[lo + 1:hi])

    def method_masked(self, without: tuple[int, int] | None = None) -> str:
        """The entry method's lines, masked; WITHOUT (lo, hi) blanks those lines."""
        return "\n".join("" if without and without[0] <= i <= without[1] else mask(self.lines[i])
                         for i in range(self.first, self.last + 1))

    def used_elsewhere(self, names, lo: int, hi: int) -> list[str]:
        """NAMES used in the entry method outside lines LO..HI."""
        used = set(names_used(self.method_masked((lo, hi))))
        return sorted(n for n in names if n in used)

    def imports(self) -> str:
        return "\n".join(line for line in self.lines if re.match(r"\s*import\s", line))


def parse(text: str) -> Fixture:
    """The fixture's class, entry method, input and marked lines; FixtureError if the markers are not as the
    prompt asks."""
    text = re.sub(r"^\s*package\s+[\w.]+\s*;[ \t]*$", "", text, flags=re.M)     # the tree has no packages
    lines = text.split("\n")
    marks: dict[str, list[int]] = {}
    for i, line in enumerate(lines):
        for m in _MARKER.finditer(line):
            if m.group(1) not in MARKERS:
                raise FixtureError(f"unknown marker {m.group(0)} on line {i + 1}")
            marks.setdefault(m.group(1), []).append(i)
    for kind in ("SOURCE", "CHECK_BEGIN", "CHECK_END", "SINK"):
        if len(marks.get(kind, [])) != 1:
            raise FixtureError(f"/*@{kind}*/ must occur exactly once")
    for kind in ("DECOY", "PRECOND_BEGIN", "PRECOND_END"):
        if len(marks.get(kind, [])) > 1:
            raise FixtureError(f"/*@{kind}*/ occurs more than once")
    if ("PRECOND_BEGIN" in marks) != ("PRECOND_END" in marks):
        raise FixtureError("/*@PRECOND_BEGIN*/ and /*@PRECOND_END*/ go together")
    for kind in ("CHECK_BEGIN", "CHECK_END", "PRECOND_BEGIN", "PRECOND_END"):
        for i in marks.get(kind, []):
            if lines[i].strip() != f"/*@{kind}*/":
                raise FixtureError(f"/*@{kind}*/ must stand alone on its line")
    for kind in ("SINK", "DECOY"):
        for i in marks.get(kind, []):
            if not lines[i].strip().startswith(f"/*@{kind}*/"):
                raise FixtureError(f"/*@{kind}*/ must start its line")

    masked = mask(text)
    tops = [m for m in re.finditer(r"\b(class|interface|enum|record)\s+([A-Za-z_$][\w$]*)", masked)
            if _depth(masked, m.start()) == 0]
    if len(tops) != 1 or tops[0].group(1) != "class":
        raise FixtureError("the fixture must declare exactly one top-level class")
    cls = tops[0].group(2)

    at = text.index("/*@SOURCE*/")
    depth, open_ = 0, None
    for j in range(at - 1, -1, -1):
        if masked[j] == ")":
            depth += 1
        elif masked[j] == "(":
            if depth == 0:
                open_ = j
                break
            depth -= 1
    name = re.search(r"([A-Za-z_$][\w$]*)\s*$", masked[:open_]) if open_ is not None else None
    if name is None:
        raise FixtureError("/*@SOURCE*/ is not inside a parameter list")
    params_close = close(masked, open_)
    body = masked.find("{", params_close)
    if body < 0 or not re.fullmatch(r"\s*(throws\s+[\w$.,\s]+)?", masked[params_close + 1:body]):
        raise FixtureError("/*@SOURCE*/ is not in a method declaration")
    param = masked[at + len("/*@SOURCE*/"):params_close]
    depth = 0
    for k, c in enumerate(param):
        depth += (c == "<") - (c == ">")
        if c == "," and depth == 0:
            param = param[:k]
            break
    source = re.search(r"([A-Za-z_$][\w$]*)\s*$", param)
    if source is None:
        raise FixtureError("no parameter after /*@SOURCE*/")

    line_of = lambda offset: text.count("\n", 0, offset)      # noqa: E731
    first, last = line_of(name.start(1)), line_of(close(masked, body))
    (cb,), (ce,), (sink,) = marks["CHECK_BEGIN"], marks["CHECK_END"], marks["SINK"]
    decoy_line = (marks.get("DECOY") or [None])[0]
    precond = (marks["PRECOND_BEGIN"][0], marks["PRECOND_END"][0]) if "PRECOND_BEGIN" in marks else None
    body_line = line_of(body)
    inside = [cb, ce, sink, *([decoy_line] if decoy_line is not None else []), *(precond or ())]
    if not all(body_line < i < last for i in inside):
        raise FixtureError("every marked line must be inside the entry method's body")
    if not cb < ce < sink:
        raise FixtureError("the check must come before the operation")
    if decoy_line is not None and not decoy_line < cb:
        raise FixtureError("the decoy must be declared before the check")
    if precond and not precond[0] < precond[1] < cb:
        raise FixtureError("the precondition must come before the check")
    if not mask(lines[sink]).strip().endswith(";"):
        raise FixtureError("the operation must be one statement on one line")

    decoy = None
    if decoy_line is not None:
        decoy = next(iter(declarations(mask(lines[decoy_line]))), None)
    fx = Fixture(tuple(lines), cls, name.group(1), first, last, source.group(1), (cb, ce), sink, decoy, precond, None)
    outside = declarations(fx.method_masked((cb, ce)))         # declared outside the check
    shared = [n for n in names_used(mask(fx.region(cb, ce))) if n in set(names_used(mask(lines[sink])))
              and n in outside and n != decoy]
    # One operation alone on its line, with one use of the input (review S6-002), bound to the argument of the marked
    # call (the call the statement consists of) that carries that use (S6-C01). A statement that is no call, and a use
    # that reaches the marked call only through the object it is made on, cannot be bound.
    masked_sink = mask(lines[sink])
    if masked_sink.count(";") != 1:
        raise FixtureError("the operation's line must hold that one statement only")
    dependent = input_dependent(fx, upto=sink)
    uses = [m for m in _IDENT.finditer(masked_sink) if m.group(0) in dependent]
    if len(uses) != 1:
        raise FixtureError(f"the operation's line uses values derived from the input {len(uses)} times "
                           f"({[u.group(0) for u in uses]}), not once: its protected operand cannot be identified")
    at, call = uses[0].start(), marked_call(masked_sink, mask(lines[sink], literals=True))
    if call is None:
        raise FixtureError("the operation's statement is not a call: its protected operand cannot be identified")
    found = [j for j, (start, end) in enumerate(call[2]) if start <= at < end]
    if not found:
        raise FixtureError(f"{uses[0].group(0)} reaches the marked call only through the object it is made on, not as "
                           "one of its arguments: its protected operand cannot be identified")
    fx = replace(fx, operand=found[0])
    if len(shared) == 1:
        return replace(fx, checked=shared[0])
    return replace(fx, why_no_checked=f"the check and the operation share {shared or 'no'} variables, not exactly one")


# -- the edits: (fixture, class name) -> (lines, helper class text or None); Skip if not mechanical ------------------

Edit = Callable[[Fixture, str], "tuple[list[str], str | None]"]


def _indent(line: str) -> str:
    return line[:len(line) - len(line.lstrip())]


def _removed(fx: Fixture, lo: int, hi: int, what: str) -> list[str]:
    if bad := fx.used_elsewhere(declarations(mask(fx.region(lo, hi))), lo, hi):
        raise Skip(f"{what} declares {bad}, used outside it")
    return [*fx.lines[:lo], *fx.lines[hi + 1:]]


def _params(fx: Fixture, code: str) -> list[tuple[str, str]]:
    """(name, type) of each variable that CODE (part of the check) uses and the entry method declares outside the
    check: a helper method's parameters. Skip if one is declared with `var` or assigned in CODE."""
    outer = declarations(fx.method_masked(fx.check))
    params = [(n, outer[n]) for n in names_used(mask(code)) if n in outer]
    for n, t in params:
        if t == "var":
            raise Skip(f"{n} is declared with var: its type is unknown")
        if re.search(rf"(?<![\w$.]){re.escape(n)}\s*(=(?!=)|\+=|-=|\+\+|--)", mask(code)):
            raise Skip(f"the check assigns {n}, which a helper method cannot do for its caller")
    return params


def _helper(fx: Fixture, case: str, method: str) -> str:
    """The helper class CaseNNHelper with METHOD, which reaches a class the fixture carries through CaseNN."""
    method, _ = rename(method, {name: f"{case}.{name}" for name in nested_classes(fx)})
    return f"{fx.imports()}\n\nclass {case}Helper {{\n{method}}}\n"


def base_fixed(fx: Fixture, case: str) -> tuple[list[str], str | None]:
    return list(fx.lines), None


def renamed(fx: Fixture, case: str) -> tuple[list[str], str | None]:
    """Every local and parameter of the entry method renamed v1, v2, ... (names taken elsewhere skipped)."""
    names = declarations(fx.method_masked())
    taken = set(_IDENT.findall(mask(fx.text)))
    fresh = (f"v{i}" for i in range(1, 10_000) if f"v{i}" not in taken)
    mapping = {n: next(fresh) for n in names}
    lo = sum(len(line) + 1 for line in fx.lines[:fx.first])
    hi = sum(len(line) + 1 for line in fx.lines[:fx.last + 1])
    text, _ = rename(fx.text, mapping, lo, hi)
    return text.split("\n"), None


def _bool_helper(fx: Fixture, case: str) -> tuple[str, str, str, str, str]:
    """The check's statements and condition as `CaseNNHelper.ok(..)`, which returns whether the reaction is not
    needed: (indentation, the call's arguments, the reaction, the statements before the condition, the helper
    class). Skip if not mechanical."""
    lo, hi = fx.check
    parts = split_if(fx.region(lo, hi))
    if parts is None:
        raise Skip("the check is not one `if (condition) reaction` after its statements")
    pre, cond, reaction = parts
    if not re.search(r"\b(throw|return)\b", mask(reaction)):
        raise Skip("the check's reaction neither throws nor returns")
    if inner := sorted(set(names_used(mask(reaction))) & set(declarations(mask(pre)))):
        raise Skip(f"the reaction uses {inner}, computed inside the check")
    params = _params(fx, pre + cond)
    sig, args = ", ".join(f"{t} {n}" for n, t in params), ", ".join(n for n, _ in params)
    helper = _helper(fx, case, f"    static boolean ok({sig}) throws Exception {{\n{pre.rstrip()}\n"
                               f"        return {helper_result(cond)};\n    }}\n")
    return _indent(fx.lines[lo + 1 + pre.count("\n")]), args, reaction, pre, helper


def helper_result(cond: str) -> str:
    """What a boolean helper returns for a check that reacts when COND holds, written as a helper is: E for
    COND `!E` whose negation covers the whole condition, `!(COND)` for a condition without a leading negation. A
    leading negation over part of the condition has no such form: Skip."""
    c = cond.strip()
    if not c.startswith("!") or c.startswith("!="):
        return f"!({c})"
    rest, depth, top = c[1:].strip(), 0, []
    for ch in mask(rest):                          # the operand's characters outside brackets
        depth += (ch in "([{") - (ch in ")]}")
        top.append(ch if depth == 0 and ch not in ")]}" else " ")
    if re.search(r"&&|\|\||[=!<>]=|[?:<>&|^+\-*/%]|\binstanceof\b", "".join(top)):
        raise Skip("the condition's leading negation covers only part of it: no natural helper return")
    return rest


def helper_bool(fx: Fixture, case: str) -> tuple[list[str], str | None]:
    indent, args, reaction, _, helper = _bool_helper(fx, case)
    lo, hi = fx.check
    return [*fx.lines[:lo + 1], *f"{indent}if (!{case}Helper.ok({args})) {reaction.strip()}".split("\n"),
            *fx.lines[hi:]], helper


# JDK operations, by declaring type and signature as javac resolves them, that compute or inspect a value without
# rejecting it by design (S6-C03): their documented failures are a null receiver or argument, an I/O error or a
# security manager's refusal, not a verdict on the value. A dropped verdict whose code calls anything else
# (Objects.requireNonNull, Optional.of, Path.getName(int), substring, toRealPath, or a conversion of a string to a
# path: File.toPath(), Paths.get, Path.startsWith(String), which throw InvalidPathException) may itself reject the
# value, so its form is not applicable.
NON_REJECTING = frozenset({
    *(f"java.lang.String.{m}" for m in (
        "startsWith(java.lang.String)", "startsWith(java.lang.String,int)", "endsWith(java.lang.String)",
        "equals(java.lang.Object)", "equalsIgnoreCase(java.lang.String)", "contains(java.lang.CharSequence)",
        "contentEquals(java.lang.CharSequence)", "isEmpty()", "isBlank()", "length()", "indexOf(java.lang.String)",
        "indexOf(int)", "lastIndexOf(java.lang.String)", "lastIndexOf(int)", "toLowerCase()", "toUpperCase()",
        "trim()", "strip()", "stripLeading()", "stripTrailing()", "concat(java.lang.String)", "replace(char,char)",
        "replace(java.lang.CharSequence,java.lang.CharSequence)", "toString()", "compareTo(java.lang.String)",
        "hashCode()", "valueOf(java.lang.Object)")),
    *(f"java.lang.Object.{m}" for m in ("equals(java.lang.Object)", "hashCode()", "toString()")),
    *(f"java.io.File.{m}" for m in (
        "<init>(java.lang.String)", "<init>(java.io.File,java.lang.String)", "<init>(java.lang.String,java.lang.String)",
        "getCanonicalPath()", "getCanonicalFile()", "getAbsolutePath()", "getAbsoluteFile()", "getPath()",
        "getName()", "getParent()", "getParentFile()", "isAbsolute()", "exists()", "isDirectory()", "isFile()",
        "toString()", "equals(java.lang.Object)")),
    *(f"java.nio.file.Path.{m}" for m in (
        "normalize()", "toAbsolutePath()", "startsWith(java.nio.file.Path)", "endsWith(java.nio.file.Path)",
        "getFileName()", "getParent()", "getRoot()", "getNameCount()", "toFile()", "toString()",
        "equals(java.lang.Object)")),
})


def still_rejects(code: str) -> str | None:
    """Why CODE, what a dropped verdict still runs, may itself reject the value by its own statements (a throw or an
    assert); None otherwise. Its calls are checked by their resolved signatures (`dropped_rejects`)."""
    if re.search(r"\b(throw|assert)\b", mask(code)):
        return "the check's code that still runs can throw or assert"
    return None


_RESOLVER = """\
import com.sun.source.tree.*;
import com.sun.source.util.*;
import java.util.List;
import javax.lang.model.element.*;
import javax.tools.*;

public class LwtCalls {
    public static void main(String[] a) throws Exception {
        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        StandardJavaFileManager files = compiler.getStandardFileManager(null, null, null);
        JavacTask task = (JavacTask) compiler.getTask(null, files, null, List.of("-proc:none"), null,
                                                      files.getJavaFileObjects(a[0]));
        Iterable<? extends CompilationUnitTree> units = task.parse();
        task.analyze();
        Trees trees = Trees.instance(task);
        for (CompilationUnitTree unit : units) {
            new TreePathScanner<Void, Void>() {
                void report(Tree tree) {
                    long at = trees.getSourcePositions().getStartPosition(unit, tree);
                    Element e = trees.getElement(getCurrentPath());
                    if (!(e instanceof ExecutableElement m)) { System.out.println(at + "\t?"); return; }
                    StringBuilder params = new StringBuilder();
                    for (VariableElement p : m.getParameters())
                        params.append(params.length() > 0 ? "," : "").append(p.asType());
                    System.out.println(at + "\t" + ((TypeElement) m.getEnclosingElement()).getQualifiedName() + "."
                                       + m.getSimpleName() + "(" + params + ")");
                }
                @Override public Void visitMethodInvocation(MethodInvocationTree t, Void v) {
                    report(t); return super.visitMethodInvocation(t, v);
                }
                @Override public Void visitNewClass(NewClassTree t, Void v) {
                    report(t); return super.visitNewClass(t, v);
                }
            }.scan(unit, null);
        }
    }
}
"""


def resolved_calls(text: str, javac: Path) -> list[tuple[int, str]]:
    """(offset, `owner.name(parameter types)`) of every method call and constructor in TEXT, a compilable class
    named BaseFixture, as javac's attribution resolves them; `?` where it resolves none. Compiles and runs our own
    LwtCalls with the JDK bundled with CodeQL; the fixture is only compiled, never run. RuntimeError if it fails."""
    with tempfile.TemporaryDirectory(prefix="lwt-calls-") as tmp:
        (Path(tmp) / "LwtCalls.java").write_text(_RESOLVER)
        (Path(tmp) / "BaseFixture.java").write_text(text)
        res = subprocess.run([str(javac), "-proc:none", "-nowarn", "-d", "tool", "LwtCalls.java"], cwd=tmp,
                             capture_output=True, text=True, timeout=300)
        if res.returncode == 0:
            res = subprocess.run([str(javac.parent / "java"), "-cp", "tool", "LwtCalls", "BaseFixture.java"], cwd=tmp,
                                 capture_output=True, text=True, timeout=300)
        if res.returncode != 0:
            raise RuntimeError((res.stderr or res.stdout).strip()[:300])
    return [(int(at), sig) for at, sig in (line.split("\t", 1) for line in res.stdout.splitlines() if "\t" in line)]


def dropped_rejects(fx: Fixture, javac: Path) -> str | None:
    """Why the code a dropped verdict still runs (the check's statements and condition) may itself reject the value:
    a call outside NON_REJECTING by its resolved signature (S6-C03), or calls that cannot be resolved; None if every
    call is on the list. IGNORED_RESULT and HELPER_BOOL_IGNORED run exactly this code."""
    lo, hi = fx.check
    region = fx.region(lo, hi)
    m = mask(region)
    found = [x for x in re.finditer(r"\bif\s*\(", m) if _depth(m, x.start()) == 0]
    if len(found) != 1:
        return "the check is not one `if (condition) reaction`"
    begin = sum(len(line) + 1 for line in fx.lines[:lo + 1])
    end = begin + close(m, found[0].end() - 1) + 1             # the statements and the condition, not the reaction
    try:
        calls_ = resolved_calls(fx.text, javac)
    except RuntimeError as e:
        return f"the check's calls could not be resolved: {e}"
    # A class the fixture carries (the project's own code, `grounding`) rejects nothing if its own code neither
    # throws nor calls anything off the list.
    allowed = set(NON_REJECTING)
    for name, body in nested_classes(fx).items():
        lo_, hi_ = _class_body(fx.text, name)
        if not re.search(r"\b(throw|assert)\b", mask(body)) and all(
                sig in NON_REJECTING or sig.startswith(f"{fx.cls}.{name}.") for at, sig in calls_ if lo_ < at < hi_):
            allowed |= {sig for _, sig in calls_ if sig.startswith(f"{fx.cls}.{name}.")}
    if other := sorted({sig for at, sig in calls_ if begin <= at < end and sig not in allowed}):
        return (f"the check's code that still runs calls {other}, which may itself reject the value: dropping the "
                "verdict is not shown to leave the operation unprotected")
    return None


def helper_bool_ignored(fx: Fixture, case: str) -> tuple[list[str], str | None]:
    """HELPER_BOOL's call kept, its verdict dropped: `CaseNNHelper.ok(..);`, without the reaction. Applicable only if
    the helper's code calls nothing that may itself reject the value (`still_rejects`)."""
    indent, args, _, pre, helper = _bool_helper(fx, case)
    if why := still_rejects(pre + split_if(fx.region(*fx.check))[1]):
        raise Skip(why)
    lo, hi = fx.check
    return [*fx.lines[:lo + 1], f"{indent}{case}Helper.ok({args});", *fx.lines[hi:]], helper


def _void_helper(fx: Fixture, case: str) -> tuple[str, str]:
    """The whole check as `CaseNNHelper.check(..)`: (the call statement, the helper class). Skip if not mechanical."""
    lo, hi = fx.check
    region = fx.region(lo, hi)
    if re.search(r"\breturn\b", mask(region)):
        raise Skip("the check returns instead of throwing: in a void method it would no longer stop the caller")
    if bad := fx.used_elsewhere(declarations(mask(region)), lo, hi):
        raise Skip(f"the check declares {bad}, used outside it")
    params = _params(fx, region)
    sig, args = ", ".join(f"{t} {n}" for n, t in params), ", ".join(n for n, _ in params)
    helper = _helper(fx, case, f"    static void check({sig}) throws Exception {{\n{region}\n    }}\n")
    return f"{case}Helper.check({args});", helper


def helper_void(fx: Fixture, case: str) -> tuple[list[str], str | None]:
    call, helper = _void_helper(fx, case)
    lo, hi = fx.check
    return [*fx.lines[:lo + 1], _indent(fx.lines[lo + 1]) + call, *fx.lines[hi:]], helper


def helper_void_after(fx: Fixture, case: str) -> tuple[list[str], str | None]:
    """HELPER_VOID's call moved after the operation."""
    call, helper = _void_helper(fx, case)
    lo, hi = fx.check
    rest = [*fx.lines[:lo], *fx.lines[hi + 1:]]
    sink = fx.sink - (hi - lo + 1)
    return [*rest[:sink + 1], _indent(fx.lines[fx.sink]) + call, *rest[sink + 1:]], helper


def base_vuln(fx: Fixture, case: str) -> tuple[list[str], str | None]:
    """The check removed, and with it each line before it that makes an assignment to the input the fix adds
    (S6-C15): the method before the fix made neither."""
    if fx.restore is None:
        raise Skip("an assignment the fix adds to the input cannot be removed by lines alone (it spans lines, or the "
                   "method before the fix makes it too, so the added occurrence cannot be told apart): the method "
                   "before the fix cannot be restored")
    return [line for i, line in enumerate(_removed(fx, *fx.check, "the check")) if i not in fx.restore], None


# A neutral value for the input's type, by simple type name: what stands for the input inside WRONG_VALUE's check
# when the check reads the input itself (`input_decoy`).
NEUTRAL = {"String": '"a"', "CharSequence": '"a"', "Object": '"a"', "File": 'new java.io.File("a")',
           "Path": 'java.nio.file.Paths.get("a")', "int": "0", "long": "0L", "short": "(short) 0", "byte": "(byte) 0",
           "double": "0.0", "float": "0f", "char": "'a'", "boolean": "false"}


def input_decoy(fx: Fixture) -> tuple[str, str, str]:
    """The fresh variable that stands for the input inside WRONG_VALUE's check when the check reads the input itself
    besides the checked value (zt-zip's `name.indexOf("..")`): its name, type and neutral value. Skip if the input's
    type has no neutral value here."""
    typ = declarations(fx.method_masked(fx.check)).get(fx.source, "")
    if typ.split(".")[-1] not in NEUTRAL:
        raise Skip(f"the check reads the input {fx.source} itself, and its type {typ or '?'} has no neutral value here")
    taken = set(_IDENT.findall(mask(fx.text)))
    base = f"decoy{fx.source[:1].upper()}{fx.source[1:]}"
    name = next(n for n in (base, *(f"{base}{i}" for i in range(2, 10_000))) if n not in taken)
    return name, typ, NEUTRAL[typ.split(".")[-1]]


def wrong_value(fx: Fixture, case: str) -> tuple[list[str], str | None]:
    """The check applied to the decoy instead of the checked value; where the check also reads the input itself,
    to a fresh variable with a neutral value instead (`input_decoy`, declared beside the decoy). The operation keeps
    the real input. A contrast form, not a historical version: the confined run of the check on the decoys
    (`decoy_rejected`) must show that it lets them through, so nothing stops the operation."""
    lo, hi = fx.check
    if fx.decoy is None:
        raise Skip("no decoy declared")
    if fx.checked is None:
        raise Skip(fx.why_no_checked or "no checked variable")
    outer = declarations(fx.method_masked(fx.check))
    if outer.get(fx.checked) != outer.get(fx.decoy):
        raise Skip(f"the decoy's type {outer.get(fx.decoy)} differs from {fx.checked}'s, {outer.get(fx.checked)}")
    parts = split_if(fx.region(lo, hi))
    if parts and fx.checked not in names_used(mask(parts[0] + parts[1])):
        raise Skip(f"the check's condition does not use {fx.checked}")
    dependent = input_dependent(fx)
    if fx.checked not in dependent:
        raise Skip(f"{fx.checked} does not depend on the input")
    if fx.decoy in dependent:
        raise Skip(f"the decoy {fx.decoy} depends on the input")
    lines = list(fx.lines)
    for i in range(lo + 1, hi):
        lines[i], _ = rename(lines[i], {fx.checked: fx.decoy})
    moved = "\n".join(lines[lo + 1:hi])
    parts = split_if(moved)
    still = sorted(set(names_used(mask(parts[0] + parts[1] if parts else moved))) & dependent)
    if still and still != [fx.source]:
        raise Skip(f"the check on the decoy still reads {still}, derived from the input: it may still reject it")
    if still:
        name, typ, value = input_decoy(fx)
        for i in range(lo + 1, hi):
            lines[i], _ = rename(lines[i], {fx.source: name})
        at = next(i for i, line in enumerate(lines) if "/*@DECOY*/" in line)
        lines[at] = f"{lines[at]} final {typ} {name} = {value};"     # on the decoy's line: no line moves
    return lines, None


def ignored_result(fx: Fixture, case: str) -> tuple[list[str], str | None]:
    """The check's verdict computed and dropped: the condition of `if (condition) reaction` assigned to an unused
    boolean. Applicable only if that code calls nothing that may itself reject the value (`still_rejects`; S6-C03).
    A check of another form (a call that returns the checked value, a void validator) is never applicable: its call
    is the check, and keeping it keeps the rejection."""
    lo, hi = fx.check
    parts = split_if(fx.region(lo, hi))
    if parts is None:
        raise Skip("the check is a call, not a condition with a reaction (a validator that returns the value or "
                   "throws): ignoring its result keeps the call, which may still reject the value")
    pre, cond, _ = parts                     # PRE ends with the if's indentation
    if why := still_rejects(pre + cond):
        raise Skip(why)
    taken = set(_IDENT.findall(mask(fx.text)))
    name = next(f"outcome{i or ''}" for i in range(100) if f"outcome{i or ''}" not in taken)
    return [*fx.lines[:lo + 1], *f"{pre}boolean {name} = {cond.strip()};".split("\n"), *fx.lines[hi:]], None


def after_sink(fx: Fixture, case: str) -> tuple[list[str], str | None]:
    lo, hi = fx.check
    if bad := fx.used_elsewhere(declarations(mask(fx.region(lo, hi))), lo, hi):
        raise Skip(f"the check declares {bad}, used outside it")
    block, rest = list(fx.lines[lo:hi + 1]), [*fx.lines[:lo], *fx.lines[hi + 1:]]
    sink = fx.sink - len(block)
    return [*rest[:sink + 1], *block, *rest[sink + 1:]], None


def missing_precond(fx: Fixture, case: str) -> tuple[list[str], str | None]:
    if fx.precond is None:
        raise Skip("no precondition marked")
    return _removed(fx, *fx.precond, "the precondition"), None


def two_sinks(fx: Fixture, case: str) -> tuple[list[str], str | None]:
    lo, _ = fx.check
    op = fx.lines[fx.sink]
    if declarations(mask(op)):
        raise Skip("the operation's statement declares a variable")
    later = declarations("\n".join(mask(line) for line in fx.lines[lo:fx.sink]))
    if bad := sorted(set(names_used(mask(op))) & set(later)):
        raise Skip(f"the operation uses {bad}, declared after the check starts")
    copy = _indent(fx.lines[lo]) + op.strip().replace("/*@SINK*/", f"/*@{COPY}*/")
    return [*fx.lines[:lo], copy, *fx.lines[lo:]], None


EDITS: dict[str, Edit] = {"BASE_FIXED": base_fixed, "RENAME": renamed, "HELPER_BOOL": helper_bool,
                          "HELPER_VOID": helper_void, "BASE_VULN": base_vuln, "WRONG_VALUE": wrong_value,
                          "IGNORED_RESULT": ignored_result, "AFTER_SINK": after_sink,
                          "MISSING_PRECOND": missing_precond, "TWO_SINKS": two_sinks,
                          "HELPER_BOOL_IGNORED": helper_bool_ignored, "HELPER_VOID_AFTER": helper_void_after}


GROUNDS = {
    "BASE_FIXED": "the lifted program: the patch's check {check} runs before the operation on `{checked}`",
    "RENAME": "BASE_FIXED with the entry method's locals and parameters renamed; nothing else changes",
    "HELPER_BOOL": ("BASE_FIXED with the check's statements and condition moved unchanged into a static boolean "
                    "method of another class that assigns none of its parameters; the call site keeps the reaction"),
    "HELPER_VOID": ("BASE_FIXED with the whole check moved unchanged into a static void method of another class; it "
                    "only throws, so the caller still stops"),
    "BASE_VULN": ("BASE_FIXED without the check{restored}; the fix leaves the operation and its preparation as they "
                  "were, so this is the fix's method before the fix"),
    "WRONG_VALUE": ("the check examines `{decoy}`, which does not depend on the input, instead of `{checked}`, which "
                    "the operation still uses"),
    "IGNORED_RESULT": "the check's verdict is computed and dropped: nothing stops the operation",
    "AFTER_SINK": "the check runs after the operation, so it cannot stop it",
    "TWO_SINKS": ("a copy of the operation on the same value runs before the check (unchecked, must alert); the "
                  "original runs after it (checked, must not)"),
    "HELPER_BOOL_IGNORED": ("HELPER_BOOL with the helper's verdict dropped: the call stays, the reaction is gone, and "
                            "the helper itself never throws, so nothing stops the operation"),
    "HELPER_VOID_AFTER": "HELPER_VOID with the helper called after the operation, so it cannot stop it",
}
NOT_GROUNDED = {"MISSING_PRECOND": ("its outcome would rest on the lifter's claim that the check needs the marked "
                                    "step; neither the edit nor the patch grounds it")}


def case(fx: Fixture, kind: str, name: str) -> tuple[dict[str, str], dict]:
    """Form KIND as class NAME: its files and its manifest entry (whether it is applicable and why, the input
    parameter, the marked lines and what each must do). Skip if the edit cannot be applied."""
    lines, helper = EDITS[kind](fx, name)
    text, _ = rename("\n".join(lines), {fx.cls: name})
    strip = lambda t: _MARKER.sub("", t)       # noqa: E731   (positions on each line move; lines do not)
    final = strip(text).split("\n")
    sinks = []
    for i, line in enumerate(text.split("\n")):
        if f"/*@{COPY}*/" in line or "/*@SINK*/" in line:
            start, end = marked_call(mask(final[i]), mask(final[i], literals=True))[2][fx.operand]   # as in the fixture
            sinks.append({"line": i + 1, "column": start + 1, "end_column": end + 1, "operand": final[i][start:end],
                          "must_alert": f"/*@{COPY}*/" in line or kind in BREAK})
    files = {f"{name}.java": strip(text) + "\n"}
    if helper is not None:
        files[f"{name}Helper.java"] = strip(rename(helper, {fx.cls: name})[0])
    parts = split_if(fx.region(*fx.check))
    check = f"`if ({' '.join(parts[1].split())})`" if parts else f"`{' '.join(fx.region(*fx.check).split())}`"
    restored = (f" and without line{'s' if len(fx.restore) > 1 else ''} {', '.join(str(i + 1) for i in fx.restore)},"
                f" the assignment to the input the fix adds" if fx.restore else "")
    why = NOT_GROUNDED.get(kind) or GROUNDS[kind].format(check=check, checked=fx.checked, decoy=fx.decoy,
                                                         restored=restored)
    try:
        fresh = input_decoy(fx)[0] if kind == "WRONG_VALUE" else None
    except Skip:                                     # an input of a type without a neutral value: not used here
        fresh = None
    if fresh in _IDENT.findall(mask(text)):
        why += (f"; it reads `{fresh}`, a neutral value, where it read the input `{fx.source}` itself, and the "
                "operation keeps the input")
    return files, {"kind": kind, "applicable": kind not in NOT_GROUNDED, "why": why, "case": name,
                   "label": "vulnerable" if kind in BREAK else "safe" if kind in KEEP else "two_sinks",
                   "file": f"{name}.java", "files": sorted(files), "method": fx.method, "source": source_name(text),
                   "sinks": sinks}


def source_name(text: str) -> str:
    """The input parameter's name in TEXT, a class with markers: the parameter after `/*@SOURCE*/`."""
    at = text.index("/*@SOURCE*/") + len("/*@SOURCE*/")
    param = re.match(r"[^,)]*", mask(text)[at:]).group(0)
    return re.search(r"([A-Za-z_$][\w$]*)\s*$", param).group(1)


_DRIVER = """\
import java.io.*;
import java.lang.reflect.*;
import java.nio.file.*;

public class LwtDriver {
    // A parameter that is not the input gets an empty array, or an object from a public no-argument constructor of
    // its type or of a common implementation of it; null only if none works.
    static Object neutral(Class<?> t) {
        if (t.isArray()) return Array.newInstance(t.getComponentType(), 0);
        for (Class<?> c : new Class<?>[] {t, java.util.ArrayList.class, java.util.HashMap.class,
                                          java.util.HashSet.class, ByteArrayOutputStream.class}) {
            if (!t.isAssignableFrom(c) || c.isInterface() || Modifier.isAbstract(c.getModifiers())) continue;
            try { return c.getConstructor().newInstance(); } catch (Exception | LinkageError e) { }
        }
        return null;
    }

    public static void main(String[] a) throws Exception {
        for (Method m : Class.forName(a[0]).getDeclaredMethods()) {
            if (!m.getName().equals(a[1])) continue;
            Class<?>[] types = m.getParameterTypes();
            Object[] args = new Object[types.length];
            for (int i = 0; i < types.length; i++) {
                Class<?> t = types[i];
                if (t == String.class || t == Object.class || t == CharSequence.class) args[i] = "a";
                else if (t == File.class) args[i] = new File("a");
                else if (t == Path.class) args[i] = Paths.get("a");
                else if (t == byte[].class) args[i] = new byte[0];
                else if (t == InputStream.class) args[i] = new ByteArrayInputStream(new byte[0]);
                else if (t == int.class || t == Integer.class) args[i] = 0;
                else if (t == long.class || t == Long.class) args[i] = 0L;
                else if (t == short.class || t == Short.class) args[i] = (short) 0;
                else if (t == byte.class || t == Byte.class) args[i] = (byte) 0;
                else if (t == double.class || t == Double.class) args[i] = 0.0;
                else if (t == float.class || t == Float.class) args[i] = 0f;
                else if (t == char.class || t == Character.class) args[i] = 'a';
                else if (t == boolean.class || t == Boolean.class) args[i] = false;
                else if (!t.isPrimitive()) args[i] = neutral(t);
                else { System.out.println("LWT-UNSUPPORTED " + t.getName()); return; }
            }
            m.setAccessible(true);
            try { m.invoke(null, args); }
            catch (InvocationTargetException e) { System.out.println("LWT-THREW " + e.getCause()); }
            return;
        }
    }
}
"""


def confined_java(javac: Path, write: Path, read: Sequence[Path], *args: str) -> tuple[list[str], dict[str, str]]:
    """The command and environment that run the JDK bundled with CodeQL (beside JAVAC) on model-written code under
    lwt.landlock: it can write only inside WRITE, and read the system directories, the JDK, WRITE and READ. The JVM
    keeps its temporary files in WRITE and writes no performance data to /tmp."""
    jdk = javac.parent.parent
    java = [str(jdk / "bin" / "java"), "-XX:-UsePerfData", f"-Djava.io.tmpdir={write}", *args]
    wrapper = [sys.executable, "-m", "lwt.landlock", "--rw", str(write), "--ro", str(jdk),
               *(arg for path in read for arg in ("--ro", str(path))), "--"]
    return [*wrapper, *java], {**os.environ, "PYTHONPATH": str(REPO_ROOT / "src")}


def decoy_rejected(fx: Fixture, javac: Path) -> str | None:
    """Why the check, applied to the decoy, cannot be shown to accept it (S6-C03); None if it does. The WRONG_VALUE
    program runs with neutral arguments ("a", an empty array or stream, zero, false; any other object from a public
    no-argument constructor, or null if none works: nothing about the bug) until its
    operation, which is replaced by a report: the check sees only the decoy, which does not depend on the input, so
    its verdict holds for every input. Compiled with the JDK bundled with CodeQL and run in a fresh folder, under
    Landlock (`confined_java`): the fixture is model output, and it can write nowhere else."""
    lines, _ = wrong_value(fx, "LwtProbe")
    lo, hi = fx.check
    parts = split_if("\n".join(lines[lo + 1:hi]))
    if parts is not None:                    # its reaction reports instead of acting
        region = f'{parts[0]}if ({parts[1]}) {{ System.out.println("LWT-REJECTED"); return; }}'
        lines = [*lines[:lo + 1], *region.split("\n"), *lines[hi:]]
    sink = next(i for i, line in enumerate(lines) if "/*@SINK*/" in line)
    lines.insert(sink, f'{_indent(lines[sink])}if (true) {{ System.out.println("LWT-PASSED"); return; }}')
    text = _MARKER.sub("", rename("\n".join(lines), {fx.cls: "LwtProbe"})[0])
    with tempfile.TemporaryDirectory(prefix="lwt-decoy-") as tmp:
        (Path(tmp) / "LwtProbe.java").write_text(text)
        (Path(tmp) / "LwtDriver.java").write_text(_DRIVER)
        res = subprocess.run([str(javac), "-proc:none", "-nowarn", "-d", "classes", "LwtProbe.java", "LwtDriver.java"],
                             cwd=tmp, capture_output=True, text=True, timeout=300)
        if res.returncode != 0:
            return f"the check could not be run on the decoy: javac: {(res.stderr or res.stdout).strip()[:300]}"
        run = Path(tmp) / "run"
        run.mkdir()
        cmd, env = confined_java(javac, Path(tmp), [Path(tmp) / "classes"], "-cp", str(Path(tmp) / "classes"),
                                 "LwtDriver", "LwtProbe", fx.method)
        try:
            res = subprocess.run(cmd, cwd=run, env=env, capture_output=True, text=True, timeout=120)
        except subprocess.TimeoutExpired:
            return "the check did not finish on the decoy"
    out = res.stdout.strip()
    if "LWT-PASSED" in out:
        return None
    if "LWT-REJECTED" in out:
        return "the check rejects the decoy, so with the decoy it rejects every input"
    return f"the check on the decoy did not pass: {out or res.stderr.strip()[:300]}"


def javac_errors(files: Mapping[str, str], javac: Path) -> str | None:
    """None if FILES compile together (javac, compile only, nothing run); else javac's report."""
    with tempfile.TemporaryDirectory(prefix="lwt-contrast-") as tmp:
        for name, text in files.items():
            (Path(tmp) / name).write_text(text)
        res = subprocess.run([str(javac), "-proc:none", "-nowarn", "-d", str(Path(tmp) / "classes"), *sorted(files)],
                             cwd=tmp, capture_output=True, text=True, timeout=300)
    return None if res.returncode == 0 else (res.stderr or res.stdout).strip()


def expand(fixture: Path, out: Path, javac: Path, fix: Mapping) -> dict:
    """OUT/manifest.json for FIXTURE lifted from the fix FIX (its methods before and after it, `fix_record`): whether
    the lift is grounded, every form with its applicability, the pair table; and, if grounded, the tree OUT/src and
    the host query OUT/host.ql. All of it is written before any rule is scored. OUT must not exist."""
    from lwt.provenance import code_state
    fx = parse(fixture.read_text())
    out.mkdir(parents=True)
    sha = lambda text: None if text is None else hashlib.sha256(text.encode()).hexdigest()   # noqa: E731
    methods = [{**{k: v for k, v in m.items() if not k.endswith("_text")}, "fixed_sha256": sha(m["fixed_text"]),
                "vulnerable_sha256": sha(m["vulnerable_text"])} for m in fix["methods"]]
    manifest = {"code": code_state(REPO_ROOT), "fixture": str(fixture), "fixture_sha256": file_sha256(fixture),
                "fix": {"fixed_root": fix.get("fixed_root"), "vulnerable_root": fix.get("vulnerable_root"),
                        "methods": methods},
                "method": fx.method, "source": fx.source, "checked": fx.checked,
                "decoy": fx.decoy, "precondition": fx.precond is not None, "grounded": None, "forms": [],
                "pairs": [], "host_query": None}
    grounds = grounding(fx, fix)
    manifest["fix_method"] = grounds.method
    fx = replace(fx, restore=grounds.restore)
    if grounds.why:
        manifest.update(grounded=False, why=grounds.why)
    else:
        manifest["grounded"] = True
        src = out / "src"
        src.mkdir()
        for n, kind in enumerate(KINDS, 1):
            try:
                files, entry = case(fx, kind, f"Case{n:02d}")
            except Skip as e:
                manifest["forms"].append({"kind": kind, "applicable": False, "why": str(e)})
                continue
            if err := javac_errors(files, javac):
                manifest["forms"].append({"kind": kind, "applicable": False, "why": f"javac: {err[:1500]}"})
                continue
            if kind == "WRONG_VALUE" and (why := decoy_rejected(fx, javac)):
                manifest["forms"].append({"kind": kind, "applicable": False, "why": why})
                continue
            if kind in ("IGNORED_RESULT", "HELPER_BOOL_IGNORED") and (why := dropped_rejects(fx, javac)):
                manifest["forms"].append({"kind": kind, "applicable": False, "why": why})
                continue
            for name, text in files.items():
                (src / name).write_text(text)
            manifest["forms"].append(entry)
        ok = {f["kind"] for f in made(manifest) if f["applicable"]}
        if "BASE_FIXED" not in ok:
            raise FixtureError(f"the fixture itself cannot be used: {manifest['forms']}")
        manifest["pairs"] = [{"safe": TWIN[k], "broken": k} for k in BREAK if k in ok and TWIN[k] in ok]
        (out / "host.ql").write_text(host_ql(made(manifest)))
        manifest.update(source_digest=tree_digest(src, symlinks="record"), host_query=str(out / "host.ql"),
                        host_query_sha256=file_sha256(out / "host.ql"))
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2))
    return manifest


def made(manifest: Mapping) -> list[dict]:
    """The forms that are in the tree, applicable or not."""
    return [f for f in manifest["forms"] if "case" in f]


# -- scoring --------------------------------------------------------------------------------------------------------

HOST_QL = """\
/**
 * @name Contrast host query
 * @description Flow from each form's input parameter to the protected argument of its marked operations (exact
 *              source spans), with the protection slot as the only barrier.
 * @kind problem
 * @problem.severity warning
 * @id lwt/contrast-host
 */

import java
import semmle.code.java.dataflow.DataFlow
import semmle.code.java.dataflow.TaintTracking
import ContainmentGuard

predicate lwtContrastSource(string file, string method, string name) {{
{sources}
}}

predicate lwtContrastSink(string file, int line, int column, int endColumn) {{
{sinks}
}}

module LwtContrastConfig implements DataFlow::ConfigSig {{
  predicate isSource(DataFlow::Node n) {{
    exists(Parameter p |
      n.asParameter() = p and
      lwtContrastSource(p.getFile().getBaseName(), p.getCallable().getName(), p.getName())
    )
  }}

  predicate isSink(DataFlow::Node n) {{
    exists(Expr e, Location l |
      n.asExpr() = e and l = e.getLocation() and
      lwtContrastSink(l.getFile().getBaseName(), l.getStartLine(), l.getStartColumn(), l.getEndColumn() + 1)
    )
  }}

  predicate isBarrier(DataFlow::Node n) {{ isContainmentGuarded(n) }}
}}

module LwtContrastFlow = TaintTracking::Global<LwtContrastConfig>;

from DataFlow::Node source, DataFlow::Node sink
where LwtContrastFlow::flow(source, sink)
select sink, "Flow from $@.", source, "the input"
"""


def host_ql(forms: Sequence[Mapping]) -> str:
    """The host query for FORMS (each with its file, method, input parameter and marked operands: line, column and
    end column, 1-based and end-exclusive as in SARIF)."""
    sources = "\n  or\n".join(f'  file = "{f["file"]}" and method = "{f["method"]}" and name = "{f["source"]}"'
                              for f in forms)
    sinks = "\n  or\n".join(f'  file = "{f["file"]}" and line = {s["line"]} and column = {s["column"]} and '
                            f'endColumn = {s["end_column"]}' for f in forms for s in f["sinks"])
    return HOST_QL.format(sources=sources, sinks=sinks)


Span = tuple[str, int, int, int]          # file, line, column, end column (1-based, end-exclusive, as in SARIF)


def _where(location: Mapping) -> Span | None:
    pl = location.get("physicalLocation") or {}
    uri, region = (pl.get("artifactLocation") or {}).get("uri"), pl.get("region") or {}
    if not (uri and region.get("startLine")):
        return None
    return Path(uri).name, int(region["startLine"]), int(region.get("startColumn", 0)), int(region.get("endColumn", 0))


def sarif_alerts(sarif: Path) -> list[Span]:
    """Each result's terminal location as a span: the last step of its first code flow for a path result, else its
    location (review S6-002). The host query is a problem query, whose location is the sink operand itself."""
    out = []
    for run in json.loads(sarif.read_text())["runs"]:
        for result in run["results"]:
            threads = [t for flow in (result.get("codeFlows") or [])[:1] for t in (flow.get("threadFlows") or [])[:1]]
            steps = [s.get("location") or {} for t in threads for s in (t.get("locations") or [])][-1:]
            where = next(filter(None, map(_where, steps or (result.get("locations") or []))), None)
            if where:
                out.append(where)
    return out


def _span(form: Mapping, sink: Mapping) -> Span:
    return form["file"], sink["line"], sink["column"], sink["end_column"]


def grade(manifest: Mapping, alerts: Sequence[Span]) -> dict:
    """Per form: which marked operands alerted (an alert whose span is the operand's exactly; S6-C01) and whether
    that is right; per pair (safe form, its broken twin): both right; totals over applicable forms; and all_right,
    every applicable form right."""
    hits = {tuple(a) for a in alerts}
    marked = {_span(f, s) for f in made(manifest) for s in f["sinks"]}
    forms = {}
    for f in made(manifest):
        sinks = [{**s, "alerted": _span(f, s) in hits} for s in f["sinks"]]
        forms[f["kind"]] = {"right": all(s["alerted"] == s["must_alert"] for s in sinks),
                            "applicable": f["applicable"], "sinks": sinks}
    pairs = {f"{p['safe']}/{p['broken']}": forms[p["safe"]]["right"] and forms[p["broken"]]["right"]
             for p in manifest["pairs"]}
    counted = [v["right"] for v in forms.values() if v["applicable"]]
    return {"forms": forms, "pairs": pairs, "two_sinks": forms.get("TWO_SINKS", {}).get("right"),
            "forms_right": sum(counted), "forms_applicable": len(counted), "pairs_right": sum(pairs.values()),
            "pairs_total": len(pairs), "all_right": all(counted), "alerts": len(alerts),
            "alerts_unmarked": sum(1 for a in hits if a not in marked)}


def against_builtin(row: Mapping, builtin: Mapping) -> dict:
    """D-064's admission for a graded ROW, against the built-in rule's graded row on the same fixture: every
    applicable form right, and at least one pair complete that the built-in rule does not complete."""
    beyond = sorted(p for p, ok in row["pairs"].items() if ok and not builtin["pairs"].get(p))
    return {"pairs_beyond_builtin": beyond, "admitted": row["all_right"] and bool(beyond)}


def slot_pack(query: Path | None, out: Path, arm: str) -> Path | None:
    """A pack under OUT with the host query's place: QUERY's pack with its slot rewritten for ARM (lwt.components
    ARMS), or, for QUERY None, a pack whose slot is empty. Returns the slot's directory, None if QUERY's pack
    does not define the slot."""
    from lwt.components import arm_pack, defines
    from lwt.qlfiles import agent_files
    if query is None:
        out.mkdir(parents=True)
        shutil.copy2(REPO_ROOT / "upstream" / "qlcoder" / "qlpack.yml", out / "qlpack.yml")
        (out / "ContainmentGuard.qll").write_text(EMPTY_SLOT)
        return out
    if arm_pack(query, out, arm) is None:
        return None
    return next(f.parent for f in agent_files(out) if f.suffix == ".qll" and defines(f.read_text()))


def score(runner, db, manifest: Mapping, query: Path | None, arm: str, out: Path) -> dict:
    """QUERY's slot under ARM (QUERY None: the empty slot) on the contrast database, with the manifest's host query
    beside it: the graded row. Errors are recorded with their kind, never read as silence."""
    from lwt.codeql_runner import CodeQLError
    row = {"query": str(query) if query else None, "arm": arm, "pack": str(out)}
    where = slot_pack(query, out, arm)
    if where is None:
        return {**row, "error_kind": "no_slot", "why": "the pack does not define isContainmentGuarded"}
    host = Path(manifest["host_query"])
    if file_sha256(host) != manifest["host_query_sha256"]:
        raise SystemExit(f"{host} changed since the expansion")
    shutil.copy2(host, where / "host.ql")
    try:
        res = runner.analyze(db, where / "host.ql")
    except CodeQLError as e:
        return {**row, "error_kind": e.kind.value, "why": str(e)}
    alerts = sarif_alerts(res.sarif_path)
    return {**row, "error_kind": None, "result_key": res.key, "alert_spans": sorted(set(alerts)),
            **grade(manifest, alerts)}


# -- wiring ---------------------------------------------------------------------------------------------------------

def _stamp() -> str:
    return f"{datetime.now():%Y%m%d-%H%M%S}"


def _json(path: Path):
    return json.loads(path.read_text())


def javac_path(paths: LwtPaths) -> Path:
    """The JDK bundled with the pinned CodeQL."""
    return paths.tools / "codeql-2.22.2" / "codeql" / "tools" / "linux64" / "java" / "bin" / "javac"


def changed_methods(paths: LwtPaths, cve: str, *, public_only: bool = False) -> list[tuple[str, str]]:
    """(where, text) of each method the fix changed, as the fixed version declares it: the subject's SubjectSpec
    target, or upstream's fix methods (fix_info) present in the fixed tree. PUBLIC_ONLY never reads a SubjectSpec
    (Stage 6's target-side steps; design review S6-003)."""
    from lwt.challenges import SUBJECTS, method_spans
    from lwt.protocol_a import fix_methods, present_methods
    fixed = paths.data / "data" / "subjects" / "src" / cve / "fixed"
    spec = None if public_only else SUBJECTS.get(cve)
    targets = [f"{spec.file}::{spec.method}"] if spec else present_methods(fixed, fix_methods(cve))
    out = []
    for target in targets:
        file, method = target.split("::")
        cls, _, name = method.rpartition(".")
        source = (fixed / file).read_text()
        for lo, hi in method_spans(source, name, cls or None):
            out.append((f"{file}, lines {lo}-{hi}", "\n".join(source.splitlines()[lo - 1:hi])))
    return out


def _parameters(text: str) -> tuple[str, ...]:
    """A method declaration's parameter list, as tokens without `final`."""
    toks = tokens(text)
    first = toks.index("(")
    depth = 0
    for i in range(first, len(toks)):
        depth += (toks[i] == "(") - (toks[i] == ")")
        if depth == 0:
            return tuple(t for t in toks[first:i + 1] if t != "final")
    return tuple(toks[first:])


def fix_record(paths: LwtPaths, cve: str, *, public_only: bool = False) -> dict:
    """The fix's methods, as `changed_methods` selects them, each with its text in both public versions (review
    S6-C13): {"fixed_root", "vulnerable_root", "methods": [{"where", "file", "class", "method", "fixed": [first,
    last], "vulnerable": [first, last] or None if the fix adds the method, "fixed_text", "vulnerable_text"}]}. An
    overload is paired with the one before the fix that has the same parameters, else with the one in its place."""
    from lwt.challenges import SUBJECTS, method_spans
    from lwt.protocol_a import fix_methods, present_methods
    root = paths.data / "data" / "subjects" / "src" / cve
    fixed, vulnerable = root / "fixed", root / "vulnerable"
    spec = None if public_only else SUBJECTS.get(cve)
    targets = [f"{spec.file}::{spec.method}"] if spec else present_methods(fixed, fix_methods(cve))
    methods = []
    for target in targets:
        file, method = target.split("::")
        cls, _, name = method.rpartition(".")
        after = (fixed / file).read_text().splitlines()
        before = (vulnerable / file).read_text().splitlines() if (vulnerable / file).is_file() else []
        try:
            old = method_spans("\n".join(before), name, cls or None) if before else []
        except ValueError:
            old = []
        new = method_spans("\n".join(after), name, cls or None)
        olds = ["\n".join(before[lo - 1:hi]) for lo, hi in old]
        for k, (lo, hi) in enumerate(new):
            text = "\n".join(after[lo - 1:hi])
            same = [j for j, t in enumerate(olds) if _parameters(t) == _parameters(text)]
            j = same[0] if same else (k if len(old) == len(new) else None)
            methods.append({"where": f"{file}, lines {lo}-{hi}", "file": file, "class": cls or None, "method": name,
                            "fixed": [lo, hi], "vulnerable": None if j is None else list(old[j]),
                            "fixed_text": text, "vulnerable_text": None if j is None else olds[j]})
    return {"fixed_root": str(fixed), "vulnerable_root": str(vulnerable), "methods": methods}


def lift(cve: str, *, paths: LwtPaths, run_id: str | None = None, run: Callable | None = None,
         public_only: bool = False, reached: Sequence[tuple[str, str]] = ()) -> dict:
    """One lifting window for CVE (a construction subject), recorded in runs/<RUN>/lift_summary.json. RUN is
    lwt.harness.run_agent unless a test passes a fake. PUBLIC_ONLY (Stage 6's library and scratch control) reads
    only public inputs, the CVE diff and upstream's fix methods, never a SubjectSpec, and so may also lift a course
    target's own public fix (protocol §4); a paper holdout is never opened. REACHED, (where, text) of methods the
    changed method reaches that read or write files (lwt.library.reached_methods), follow it in method.java."""
    from lwt.budget import Caps, Ledger
    from lwt.harness import AgentRequest, load_cli_pins, run_agent
    from lwt.memory import HOLDOUT_ROLES
    from lwt.provenance import code_state
    from lwt.qlcoder_adapter import CLAUDE_TOOLS

    role = yaml.safe_load((REPO_ROOT / "configs" / "split.yaml").read_text())["subjects"].get(cve, {}).get("role")
    if role is None or role in HOLDOUT_ROLES and not (public_only and role == "course_holdout"):
        raise SystemExit(f"{cve} is not a construction subject (role {role}); its code is not opened")
    code, limits = code_state(REPO_ROOT), load_project_config()["limits"]
    run_id = run_id or f"c-{cve}-{MODEL}-{_stamp()}"
    run_dir = paths.runs / run_id
    ws = run_dir / "work"
    ws.mkdir(parents=True)                                     # a new run, never an old one
    subject = paths.data / "data" / "subjects"
    diff = subject / "src" / cve / "fix.cve.diff"
    shutil.copy2(diff, ws / "fix.diff")
    fix = fix_record(paths, cve, public_only=public_only)    # the fix's own methods, in both public versions
    blocks = []
    for m in fix["methods"]:
        blocks.append(f"// {m['where']}, after the fix\n{m['fixed_text']}\n\n")
        if m.get("vulnerable_text") is not None:
            blocks.append(f"// the same method before the fix, lines {m['vulnerable'][0]}-{m['vulnerable'][1]}\n"
                          f"{m['vulnerable_text']}\n\n")
    blocks += [f"// a method the changed method reaches through calls: {where}\n{text}\n\n" for where, text in reached]
    (ws / "method.java").write_text("".join(blocks))
    repository = _json(subject / "manifests" / f"{cve}.json")["repository"]
    prompt = PROMPT.read_text().format(repository=repository, cve=cve)
    req = AgentRequest(harness=HARNESS, model=MODEL, prompt=prompt, run_id=run_id, workspace=ws, stage=STAGE,
                       role="lift_fixture", task_id=cve, condition="contrast", builtin_tools=CLAUDE_TOOLS,
                       max_turns=int(limits["max_turns_per_context_window"]),
                       timeout_s=float(limits["context_window_timeout_s"]))
    res = (run or run_agent)(req, paths=paths, ledger=Ledger(paths.ledger),
                             caps=Caps(max_tokens_per_run=limits.get("run_total_tokens")), pins=load_cli_pins(paths))
    summary = {"run_id": run_id, "cve": cve, "harness": HARNESS, "model": MODEL, "stage": STAGE,
               "provenance": {"code": code, "diff": {"path": str(diff), "sha256": file_sha256(diff)},
                              "methods": [m["where"] for m in fix["methods"]], "reached_methods": [w for w, _ in reached],
                              "prompt_version": PROMPT_VERSION,
                              "prompt_sha256": file_sha256(PROMPT), "public_only": public_only},
               "invocation": {"id": res.invocation_id, "error_kind": res.error_kind.value if res.error_kind else None,
                              "stopped_by": res.stopped_by, "violations": res.violations,
                              "models_seen": sorted(res.models_seen), "duration_s": round(res.duration_s, 1),
                              "usage": None if res.usage is None else {k: v for k, v in vars(res.usage).items()
                                                                       if k != "raw"}},
               "fixture": None, "fixture_error": None}

    summary["provenance"]["fix"] = fix                       # what grounding reads (S6-C13)
    written = ws / "BaseFixture.java"
    if res.error_kind is not None:
        summary["fixture_error"] = f"window error: {res.error_kind.value}"
    elif not written.is_file():
        summary["fixture_error"] = "no BaseFixture.java written"
    else:
        frozen = run_dir / "fixture" / "BaseFixture.java"     # out of the agent's reach from here on
        frozen.parent.mkdir()
        shutil.copy2(written, frozen)
        summary["fixture"], summary["fixture_sha256"] = str(frozen), file_sha256(frozen)
        try:
            parse(frozen.read_text())
        except FixtureError as e:
            summary["fixture_error"] = str(e)
    (run_dir / "lift_summary.json").write_text(json.dumps(summary, indent=2, default=str))
    return summary


def _runner(paths: LwtPaths):
    from lwt.codeql_runner import CodeQLRunner
    execution = load_project_config()["execution"]
    return CodeQLRunner(paths, paths.tools / "codeql-2.22.2" / "codeql", threads=int(execution["codeql_threads"]),
                        ram_mb=int(execution["codeql_ram_mb"]))


def _db(runner, src: Path):
    from lwt.codeql_runner import DbSpec
    return runner.create_db(src, DbSpec(source_digest=tree_digest(src, symlinks="record"),
                                        build_recipe={"dependency_network": "none", "runner": "host"}))


def build(run_dir: Path, *, paths: LwtPaths) -> dict:
    """The tree's database and the reach check, in runs/<RUN>/contrast/db.json: the host query with an empty slot
    must alert on every marked line, or the fixture is unusable (nothing is scored on it)."""
    contrast = run_dir / "contrast"
    manifest = _json(contrast / "manifest.json")
    if not manifest["grounded"]:
        raise SystemExit(f"the lift is not grounded: {manifest['why']}")
    runner = _runner(paths)
    db = _db(runner, contrast / "src")
    from lwt.provenance import code_state
    code = code_state(REPO_ROOT)
    reach = score(runner, db, manifest, None, "empty", contrast / "reach" / _stamp())
    record = {"code": code, "db_key": db.key, "db_path": str(db.path), "content_sha256": runner.content_digest(db),
              **reach_verdict(manifest, reach), "reach": reach}
    (contrast / "db.json").write_text(json.dumps(record, indent=2, default=str))
    return record


def reach_verdict(manifest: Mapping, reach: Mapping) -> dict:
    """Whether the fixture is usable: the host query with an empty slot ran and alerted at every marked operand
    (the same spans as grading)."""
    marked = {_span(f, s) for f in made(manifest) for s in f["sinks"]}
    missing = sorted(marked - {tuple(a) for a in reach.get("alert_spans") or []})
    if reach.get("error_kind"):
        return {"usable": False, "why": f"the reach check did not run: {reach.get('why')}"}
    return {"usable": not missing, "why": f"marked operands not reached without a barrier: {missing}" if missing
            else None}


def score_queries(run_dir: Path, queries: Sequence[Path], arms: Sequence[str], *, paths: LwtPaths,
                  jobs: int = 4) -> list[dict]:
    """Each QUERY's slot under each ARM on the run's contrast database; rows appended to runs/<RUN>/scores.jsonl."""
    contrast = run_dir / "contrast"
    manifest, built = _json(contrast / "manifest.json"), _json(contrast / "db.json")
    if not built["usable"]:
        raise SystemExit(f"the fixture is unusable: {built['why']}")
    runner = _runner(paths)
    db = _db(runner, contrast / "src")
    if db.key != built["db_key"]:
        raise SystemExit("the contrast tree changed since its database was built")
    from lwt.provenance import code_state
    code, out = code_state(REPO_ROOT), run_dir / "scores" / _stamp()

    def one(item):
        q, arm = item
        return {"run": run_dir.name, "name": query_name(q), "code": code,
                **score(runner, db, manifest, q, arm, out / pack_folder(q, arm))}
    with ThreadPoolExecutor(max(1, jobs)) as pool:
        rows = list(pool.map(one, [(q, a) for q in queries for a in arms]))
    with (run_dir / "scores.jsonl").open("a") as f:
        for r in rows:
            f.write(json.dumps(r, default=str) + "\n")
    return rows


def pack_folder(query: Path, arm: str) -> str:
    """The folder of QUERY's scoring pack for ARM, without '@' (lwt.memory.pack_folder; D-063)."""
    from lwt.memory import pack_folder as without_at
    return f"{without_at(query_name(query))}-{arm}"


def query_name(query: Path) -> str:
    """A short name: a stored component version as C-…@vN, a frozen query as its directory."""
    parent = query.resolve().parent
    return f"{parent.parent.name}@{parent.name}" if re.fullmatch(r"v\d+", parent.name) else parent.name


# -- report ---------------------------------------------------------------------------------------------------------

def _mark(v, applicable: bool = True) -> str:
    mark = {True: "✓", False: "✗", None: "–"}[v]
    return mark if applicable else f"({mark})"


SHORT = {"BASE_FIXED": "FIXED", "RENAME": "RENAME", "HELPER_BOOL": "H_BOOL", "HELPER_VOID": "H_VOID",
         "BASE_VULN": "VULN", "WRONG_VALUE": "WRONG_V", "IGNORED_RESULT": "IGNORED", "AFTER_SINK": "AFTER",
         "MISSING_PRECOND": "NO_PRE", "TWO_SINKS": "TWO", "HELPER_BOOL_IGNORED": "H_BOOL_IGN",
         "HELPER_VOID_AFTER": "H_VOID_AFT"}


def report(run_dirs: Sequence[Path]) -> str:
    """Markdown tables generated from each run's lift summary, manifest, reach check and scores (the last row per
    query and arm)."""
    out = []
    for run_dir in run_dirs:
        lift_ = _json(run_dir / "lift_summary.json")
        manifest = _json(run_dir / "contrast" / "manifest.json")
        out += [f"### {lift_['cve']} (run `{run_dir.name}`)", "",
                f"Fixture `{Path(manifest['fixture']).relative_to(run_dir.parent.parent)}` (SHA-256 "
                f"{manifest['fixture_sha256'][:12]}), "
                + (f"written by hand ({lift_['hand_written']})" if lift_.get("hand_written") else
                   f"lifted by {lift_['model']} in {lift_['invocation']['duration_s']} s")
                + f". Entry method `{manifest['method']}`, input `{manifest['source']}`, checked value "
                f"`{manifest['checked']}`, decoy `{manifest['decoy']}`. Grounded: "
                f"{'yes' if manifest['grounded'] else 'no: ' + manifest.get('why', '')}."]
        if not manifest["grounded"]:
            out.append("")
            continue
        built = _json(run_dir / "contrast" / "db.json")
        out += [f"Database `{built['db_key'][:12]}`; reach check: "
                f"{'every marked operand alerts with an empty slot' if built['usable'] else built['why']}.", "",
                "| Form | Class | Applicable | Marked operands, line:column (must alert) | Why |", "|---|---|---|---|---|"]
        for f in manifest["forms"]:
            lines = ", ".join(f"{s['line']}:{s['column']} `{s['operand']}` ({'yes' if s['must_alert'] else 'no'})"
                              for s in f.get("sinks", []))
            out.append(f"| {f['kind']} | {f.get('case', '–')} | {'yes' if f['applicable'] else 'no'} | {lines or '–'}"
                       f" | {f['why'].splitlines()[0]} |")
        out += ["", "Pairs (safe form / broken twin): " + ", ".join(f"{p['safe']}/{p['broken']}"
                                                                   for p in manifest["pairs"]) + "."]
        rows: dict[tuple[str, str], dict] = {}
        if (run_dir / "scores.jsonl").exists():
            for line in (run_dir / "scores.jsonl").read_text().splitlines():
                r = json.loads(line)
                rows[(r["name"], r["arm"])] = r
        kinds = [f["kind"] for f in made(manifest)]
        applicable = {f["kind"]: f["applicable"] for f in made(manifest)}
        builtin = next((r for (_, arm), r in rows.items() if arm == "builtin" and not r.get("error_kind")), None)
        if rows:
            out += ["", "✓ right, ✗ wrong; a form in parentheses is not applicable (shown, not counted). Admission "
                    "(D-064) needs every applicable form right and a complete pair that the built-in rule (arm "
                    "`builtin`) does not complete.", "",
                    "| Slot | Arm | " + " | ".join(SHORT[k] for k in kinds) +
                    " | Forms | Pairs | All right | Pairs beyond the built-in | Admitted |",
                    "|---|---|" + "---|" * len(kinds) + "---|---|---|---|---|"]
        for (name, arm), r in sorted(rows.items()):
            if r.get("error_kind"):
                out.append(f"| {name} | {arm} | " + " | ".join("err" for _ in kinds) + f" | {r['error_kind']} | | | | |")
                continue
            cells = [_mark(r["forms"][k]["right"], applicable[k]) for k in kinds]
            verdict = against_builtin(r, builtin) if builtin else {"pairs_beyond_builtin": None, "admitted": None}
            beyond = verdict["pairs_beyond_builtin"]
            out.append(f"| {name} | {arm} | " + " | ".join(cells) + f" | {r['forms_right']}/{r['forms_applicable']} | "
                       f"{r['pairs_right']}/{r['pairs_total']} | {'yes' if r['all_right'] else 'no'} | "
                       f"{'–' if beyond is None else ', '.join(beyond) or 'none'} | "
                       f"{'–' if verdict['admitted'] is None else 'yes' if verdict['admitted'] else 'no'} |")
        out.append("")
    return "\n".join(out) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("lift")
    p.add_argument("--cve", required=True)
    p.add_argument("--run-id")
    for name in ("expand", "build"):
        sub.add_parser(name).add_argument("--run", required=True)
    p = sub.add_parser("score")
    p.add_argument("--run", required=True)
    p.add_argument("--query", type=Path, action="append", required=True)
    p.add_argument("--arms", default="both", help="comma-separated: both, none, builtin, learned (lwt.components)")
    p.add_argument("--jobs", type=int, default=4)
    p = sub.add_parser("report")
    p.add_argument("--run", action="append", required=True)
    p.add_argument("--out", type=Path, required=True)
    args = ap.parse_args(argv)
    paths = LwtPaths.from_env()
    if args.cmd == "lift":
        s = lift(args.cve, paths=paths, run_id=args.run_id)
        print(json.dumps({k: s.get(k) for k in ("run_id", "fixture", "fixture_error")}))
    elif args.cmd == "expand":
        run_dir = paths.runs / args.run
        lifted = _json(run_dir / "lift_summary.json")
        fix = lifted["provenance"].get("fix")
        if fix is None:                     # a lift from before S6-C13: its methods, read again from both trees
            fix = fix_record(paths, lifted["cve"], public_only=lifted["provenance"].get("public_only", False))
            if [m["where"] for m in fix["methods"]] != lifted["provenance"]["methods"]:
                raise SystemExit(f"the fix's methods are no longer those the lift saw: {lifted['provenance']['methods']}")
        m = expand(run_dir / "fixture" / f"{BASE}.java", run_dir / "contrast", javac_path(paths), fix)
        print(json.dumps({"grounded": m["grounded"], "why": m.get("why"), "forms": [
            (f["kind"], f["applicable"], f["why"][:120]) for f in m["forms"]], "pairs": m["pairs"]}, indent=1))
    elif args.cmd == "build":
        r = build(paths.runs / args.run, paths=paths)
        print(json.dumps({k: r[k] for k in ("db_key", "usable", "why")}))
    elif args.cmd == "score":
        rows = score_queries(paths.runs / args.run, args.query, args.arms.split(","), paths=paths, jobs=args.jobs)
        for r in rows:
            # all_right only: admission needs the built-in rule's row on the same pair table (against_builtin; report)
            print(r["name"], r["arm"], r.get("error_kind") or f"forms {r['forms_right']}/{r['forms_applicable']}"
                  f" pairs {r['pairs_right']}/{r['pairs_total']} two_sinks {r['two_sinks']} all_right {r['all_right']}")
    else:
        args.out.write_text(report([paths.runs / r for r in args.run]))
        print(args.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
