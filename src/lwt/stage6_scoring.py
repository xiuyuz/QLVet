"""Stage 6 scorer (docs/STAGE6_PROTOCOL.md §5; design review S6-001, S6-002, S6-004, S6-011; code review S6-SCORE-*).

Turns the predictions of several arms (queries) on a CVE's labelled variants, and each draw's record
(`lwt.stage6_records`), into the report's numbers and the pre-registered success decision. Nothing here calls a
model; `predict` runs CodeQL through `CodeQLRunner`.

- **Verdicts.** Primary: the method level, QLCoder's rule (an alert touching the patched method; `lwt.protocol_a`).
  A one-edit pair lies within one method, so an alert elsewhere in that method fires on both members and cannot
  complete it. Secondary: at the operation, an alert whose endpoint (a primary location, or the last step of a code
  flow's thread) lies on the line of the write the CVE's own attack reaches (`SubjectSpec.operation`), resolved in
  each variant's own source. An operation verdict counts only where both blind label audits (D-064) recorded the
  write they found on that variant's program, on the anchor's lines (`gate_operation`; label builder review
  S6-LB-001); every other one is set aside before any table or decision reads it.
- **Pairs** (S6-004). On the fixed base: T00 (the rebuilt fixed version, historical support) with its one-edit twins
  T07F (its check on another value), T08F (its check's result ignored) and T09F (its check after the write), and the
  helper T04 with T04B (the helper's result ignored). A twin counts only if its diff from its anchor is exactly the
  named edit at its place (`one_edit`); identical programs count once.
- **Scores** (S6-011). Every arm is scored on the same cases, whatever its legacy pair test: `label_cve` (primary),
  `label_strict` and the agreed-label subset (secondary views), over the labels whose review status is scored
  ("accepted" by default).
- **Success** (S6-001; §5 items 1-3), per target over both scheduled draws, each decided on its own, in three-valued
  logic: True, False, or None (undecided) when a verdict that was not evaluated could change the comparison. Pair
  counts and transferred repairs are taken at the primary level; item 3 (no unsafe variant silenced) must hold at the
  method level and at the operation. A draw's record decides what its comparisons may count for (end-to-end wins only
  from "scored" draws; `lwt.stage6_records`), and its `arm_status`, when present, which arms ran (`ARM_RAN`): a
  rejected diagnostic is scored like any query but takes part in no end-to-end comparison.
- **Ladders** (D-085, D-086). A draw record that carries `ladders` has each setting's selection, made on the target
  side from public inputs only (`lwt.stage6_target.ladders`: QLCoder's own pair test). The scorer applies it as
  recorded (`with_ladders`): the setting's predictions are its selected arm's, marked "selected", and decisions.json
  and the report repeat the selection. Nothing here selects or tests, so no evaluator state can change a selection;
  the legacy pair test in the tables is an evaluation measure only. Records without ladders (every record before
  D-085) are scored as before.

    python -m lwt.stage6_scoring predict --cve CVE --draw 1 --arm NAME=QUERY [...] --out FILE.jsonl
    python -m lwt.stage6_scoring report FILE.jsonl [...] --out reports/NAME.md [--decisions FILE.json]
    python -m lwt.stage6_scoring standard --bundle DIR --out DIR2      standard CodeQL's CWE-22 queries, scored alike

`report` and `standard` never write over an output that exists (`refuse_overwrite`; --replace is a deliberate
rewrite): an exact replay of a scored bundle writes to new paths and is compared with the recorded files, and any other
result is an alternative analysis, never a replacement. A scored bundle's predict.json lists the draws evaluated, and
they score such a bundle again only where each of those draws loads with the cohort its predictions cover: from the
evaluator registry that scored it and the data root's challenge records as they were. Otherwise they exit nonzero
before writing anything (`require_rescore`; review S6-005).
"""

from __future__ import annotations

import argparse
import csv
import filecmp
import json
import os
import re
import sys
from collections import Counter
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime
from pathlib import Path

from lwt.challenges import (Operation, SubjectSpec, check_text, closing, java_tokens, method_spans, operation_lines,
                            pair_jar_drift, program_digest, require_published, spec_for, with_inventory)
from lwt.stage6_records import DRAWS, END_TO_END_STATUSES, SETTINGS, SUCCESS_STATUSES, is_draw_record

Verdict = bool | None
EDITS = {"T07": "check on another value", "T08": "result ignored", "T09": "check after the write"}
PAIRS = (("T00", "T07F", "T07"), ("T00", "T08F", "T08"), ("T00", "T09F", "T09"), ("T04", "T04B", "T08"))
GENERATOR_TWINS = (("T00", "T07", "T07"), ("T00", "T08", "T08"), ("T00", "T09", "T09"))   # Stage 3's, for the record
TWIN_EDITS = {                      # the edit each twin family makes to its anchor (decisions.json's pair_families)
    "T07F": "the check tests another value", "T08F": "the result is ignored",
    "T09F": "the check runs after the write", "T04B": "the helper's result is ignored",
    "T07": "the generator's reference check, on another value", "T08": "the generator's reference check, its "
    "result ignored", "T09": "the generator's reference check, after the write"}      # Stage 3's: the location rule
LEVELS = {"method": "method level (QLCoder's rule)", "operation": "at the operation",
          "method_with_sink": "method level, the write method counted too"}
HARM_LEVELS = ("method", "operation")      # item 3 must hold at both
AUDITORS = ("gpt-6.2-astra", "opus-5-5")   # D-064's blind label checkers; an operation verdict counts only where both
                                           # recorded the write on the anchor (S6-LB-001, `gate_operation`)
VIEWS = ("label_cve", "label_strict", "agreed")
COMPARATORS = ("builtin", "simple_memory", "scratch")            # §5 success item 1
END_TO_END = ("simple_memory_stage5", "matched_compute")           # §5: an end-to-end claim also beats these
# A draw record's `arm_status` (arm -> status; written by s6-runners' lwt.stage6_target.arm_status): an arm ran if its
# status is in ARM_RAN. A "rejected_diagnostic" is a synthesis's last compiling query when none passed the pair test
# (§5): scored like any query, in the tables and items 1-3, but never an end-to-end output, so it takes part in no
# end-to-end comparison. Any other status says why an arm has no query ("unavailable (<reason>)", "not_built",
# "not_run", "pending", "error"): the arm did not run. A record without `arm_status` declares its arms as before.
# Its `synthesis` (arm -> "accepted" or "rejected") keeps a synthesis's outcome apart from its arm's availability: a
# control whose synthesis was rejected counts as rejected for the target's verdict even when its arm became
# unavailable at the freeze (review S6-SCORE-003, round 7).
DIAGNOSTIC = "rejected_diagnostic"
# The label disposition's final record ($LWT_DATA_ROOT/data/stage6/labels/final.json, written by lwt.stage6_labels)
# names, per CVE, the families whose drop by the label builder the operator rejected ({CVE: [family, ...]}); each
# reason is under "drops" ({CVE: {"families": {family: {"decision", "reason", ...}}}}). Those families' variants were
# never scored, so §5 item 3 cannot be confirmed on that target (review S6-LB-010).
REJECTED_DROPS = "item3_undecided"


def rejected_drops(final: Path) -> dict[str, dict[str, str]]:
    """CVE -> family -> reason for each rejected drop in the label disposition's final record FINAL; {} without one."""
    record = json.loads(final.read_text()) if final.is_file() else {}
    drops = record.get("drops") or {}
    return {cve: {f: (((drops.get(cve) or {}).get("families") or {}).get(f) or {}).get("reason")
                  or "the operator rejected the label builder's drop" for f in families}
            for cve, families in (record.get(REJECTED_DROPS) or {}).items()}
ARM_RAN = ("accepted", "built", "fallback", DIAGNOSTIC)


# -- verdict at the operation (S6-002) ------------------------------------------------------------------------

def _uri_line(loc: Mapping) -> tuple[str, int] | None:
    pl = loc.get("physicalLocation") or {}
    uri, line = (pl.get("artifactLocation") or {}).get("uri"), (pl.get("region") or {}).get("startLine")
    return (uri, int(line)) if uri and line else None


def endpoints(result: Mapping) -> list[tuple[str, int]]:
    """An alert's endpoints, (uri, line): its primary locations and the last step of each code-flow thread."""
    locs = list(result.get("locations") or [])
    for flow in result.get("codeFlows") or []:
        for thread in flow.get("threadFlows") or []:
            steps = thread.get("locations") or []
            if steps:
                locs.append(steps[-1].get("location") or {})
    return [p for p in map(_uri_line, locs) if p]


def at_operation(sarif: Path, file: str, first: int, last: int) -> dict:
    """Whether some alert in SARIF has an endpoint in FILE on a line in [FIRST, LAST], and how many alerts do."""
    n = sum(any(uri == file and first <= line <= last for uri, line in endpoints(result))
            for run in json.loads(sarif.read_text())["runs"] for result in run["results"])
    return {"operation": n > 0, "alerts_at_operation": n}


def predict_row(runner, query: Path, case, op: Operation | None, call: tuple[int, int] | None = None) -> dict:
    """QUERY on CASE (an `lwt.refine_run.Case`): the method-level verdicts of `lwt.protocol_a` ("method", and
    "method_with_sink") and the verdict at the operation, from the same SARIF. An evaluation error or a missing
    database is None for both, never a negative; so is a source tree that is missing or unreadable (error_kind
    "source", with the error), and an anchor that does not resolve leaves the operation verdict None. The operation's
    lines are its anchored call's (CALL, `SubjectSpec.operation_call`) around the anchor in CASE's own source, else the
    anchor's (label builder review S6-LB-001)."""
    from lwt.refine_run import case_row
    unevaluated = {"method": None, "method_with_sink": None, "error_kind": "source", "result_key": None,
                   "operation": None}
    if case.source is None or not Path(case.source).is_dir():
        return {**unevaluated, "source_error": f"the source {case.source} is unavailable"}
    try:
        row = case_row(runner, query, case)
    except OSError as e:                      # a source tree that cannot be read: not evaluated, the batch goes on
        return {**unevaluated, "source_error": str(e)}
    out = {"method": row.get("positive"), "method_with_sink": row.get("positive_with_sink"),
           "error_kind": row.get("error_kind"), "result_key": row.get("result_key"), "operation": None,
           "db_key": getattr(case.db, "key", None)}
    if out["error_kind"] or out["method"] is None or op is None:
        return out
    try:
        first, last = operation_lines(case.source, op)
    except (OSError, ValueError) as e:
        return {**out, "operation_error": str(e)}
    if call:
        first, last = first - call[0], last + call[1]
    sarif = runner.result_root / row["result_key"] / "results.sarif"
    return {**out, "operation_lines": [first, last], **at_operation(sarif, op.file, first, last)}


# -- one-edit twins (S6-004) ----------------------------------------------------------------------------------

_IDENT = re.compile(r"[A-Za-z_$][\w$]*")
_KEYWORDS = frozenset("if else for while do switch case return throw try catch finally new this super assert "
                      "break continue synchronized".split())
_OPEN, _CLOSE = {"(", "{", "["}, {")", "}", "]"}


def _tokens(java: str, skip: tuple[int, int] = (0, 0)) -> tuple[list[str], list[int]]:
    """JAVA's tokens (`lwt.challenges.java_tokens`) and their lines; tokens that start inside the character span SKIP
    are left out."""
    toks, lines, line, last = [], [], 1, 0
    for tok, start in java_tokens(java):
        line, last = line + java.count("\n", last, start), start
        if not skip[0] <= start < skip[1]:
            toks.append(tok)
            lines.append(line)
    return toks, lines


def tokens(java: str) -> list[str]:
    return _tokens(java)[0]


def _show(toks: Sequence[str], limit: int = 150) -> str:
    """TOKS as readable code."""
    s = re.sub(r" ([.,;)\]])", r"\1", re.sub(r"([.(\[!]) ", r"\1", " ".join(toks)))
    s = re.sub(r"\b(?!(?:if|while|for|switch|catch)\b)(\w+) \(", r"\1(", s)
    return s if len(s) <= limit else s[:limit - 1] + "…"


def _prefix(a: Sequence[str], b: Sequence[str]) -> int:
    n = 0
    while n < min(len(a), len(b)) and a[n] == b[n]:
        n += 1
    return n


def _expression(toks: Sequence[str]) -> bool:
    """Whether TOKS lie inside one expression: balanced brackets, no statement or block boundary."""
    depth = 0
    for x in toks:
        if x in (";", "{", "}"):
            return False
        depth += (x in ("(", "[")) - (x in (")", "]"))
        if depth < 0:
            return False
    return depth == 0


def _statements(toks: Sequence[str]) -> list[list[str]]:
    """Top-level statements: each ends with ';' at depth 0, or with a '}' back at depth 0 that no else, catch or
    finally continues."""
    out, cur, depth = [], [], 0
    for k, x in enumerate(toks):
        cur.append(x)
        depth += (x in _OPEN) - (x in _CLOSE)
        nxt = toks[k + 1] if k + 1 < len(toks) else None
        if depth == 0 and (x == ";" or (x == "}" and nxt not in ("else", "catch", "finally"))):
            out.append(cur)
            cur = []
    return out + ([cur] if cur else [])


def _declaration(stmt: Sequence[str]) -> tuple[str, int] | None:
    """(name, index of '=') of a local declaration `Type name = ...;`, else None."""
    if not stmt or stmt[-1] != ";" or not _IDENT.fullmatch(stmt[0]) or stmt[0] in _KEYWORDS:
        return None
    for k in range(2, len(stmt) - 1):
        if stmt[k] == "=" and stmt[k + 1] != "=":
            head = stmt[:k - 1]
            if _IDENT.fullmatch(stmt[k - 1]) and all(_IDENT.fullmatch(x) or x in ".<>[],?" or x in (">>", ">>>")
                                                     for x in head):
                return stmt[k - 1], k
            return None
    return None


def _not(toks: Sequence[str]) -> list[str]:
    return list(toks[1:] if toks[:1] == ["!"] else toks)


_SPLIT = {"&&", "||", "==", "!=", "<=", ">=", "&", "|", "=", "<", ">", "^", "?", ":"}   # top-level boolean and
                                                      # comparison operators (java_tokens keeps them whole)


def _unwrap(seg: Sequence[str]) -> tuple[list[str], int]:
    """SEG without its leading negations and enclosing parentheses, and the negations' parity."""
    seg, neg = list(seg), 0
    while True:
        if seg[:1] == ["!"]:
            seg, neg = seg[1:], neg ^ 1
        elif seg[:1] == ["("] and closing(seg, 0) == len(seg) - 1:
            seg = seg[1:-1]
        else:
            return seg, neg


def _decision(expr: Sequence[str], inits: Mapping[str, Sequence[str]], hops: int = 3) -> tuple:
    """The operations that produce a boolean expression's value: its top-level operators and, for each operand, its
    negation and its last top-level call (the call whose result the operand is; constructors excluded). An operand
    that is a local of INITS is followed to its initializer, at most HOPS times; a parenthesized compound is taken
    apart the same way."""
    ops, segs, cur, depth = [], [], [], 0
    for x in expr:
        if depth == 0 and x in _SPLIT:
            segs.append(cur)
            cur = []
            ops.append(x)
            continue
        depth += (x in ("(", "[")) - (x in (")", "]"))
        cur.append(x)
    segs.append(cur)
    parts = []
    for seg in segs:
        seg, neg = _unwrap(seg)
        if len(seg) == 1 and seg[0] in inits and hops:
            parts.append((neg, _decision(inits[seg[0]], inits, hops - 1)))
            continue
        last, depth, compound = None, 0, False
        for k, x in enumerate(seg):
            if depth == 0 and x in _SPLIT:
                compound = True
            if depth == 0 and _IDENT.fullmatch(x) and seg[k + 1:k + 2] == ["("] and seg[k - 1:k] != ["new"]:
                last = x
            depth += (x in ("(", "[")) - (x in (")", "]"))
        parts.append((neg, _decision(seg, inits, hops) if compound else last))
    return tuple(ops), tuple(parts)


def _guard(check: Sequence[str]) -> tuple | None:
    """The decision (`_decision`) of CHECK's first if statement, found without reference to any edit: the locals CHECK
    declares or assigns before it are followed to their initializers. None if CHECK has no if."""
    if "if" not in check:
        return None
    i = check.index("if")
    if check[i + 1:i + 2] != ["("]:
        return None
    inits = {}
    for stmt in _statements(check[:i]):
        if d := _declaration(stmt):
            inits[d[0]] = stmt[d[1] + 1:-1]
        elif len(stmt) > 3 and _IDENT.fullmatch(stmt[0]) and stmt[1] == "=" and stmt[2] != "=":
            inits[stmt[0]] = stmt[2:-1]
    return _decision(check[i + 2:closing(check, i + 1)], inits)


def _names(decision: tuple | None) -> list[str]:
    """The calls of a decision, in order, for messages."""
    if decision is None:
        return []
    return [n for _, part in decision[1] for n in (_names(part) if isinstance(part, tuple) else [part or "?"])]


def _other_value(a: list[str], b: list[str], operand: list[str] | None = None) -> list[str]:
    """T07: B is A with one value replaced by another expression; B may also declare new names for it. The changed
    span (the shortest one, after the common start and end) must lie inside the spec's designated OPERAND, when there
    is one, and the operation that produces the guard decision (`_guard`, found apart from the span, through a local
    boolean's initializer too) must be the same in B: a field or receiver substitution keeps it, another predicate
    does not."""
    kept = [x for s in _statements(b) if (d := _declaration(s)) is None or d[0] in a for x in s]
    p = _prefix(a, kept)
    q = _prefix(a[p:][::-1], kept[p:][::-1])
    old, new = a[p:len(a) - q], kept[p:len(kept) - q]
    if not (old and new and _expression(old) and _expression(new)):
        return [f"T07: not one value replaced by another: the anchor's check has `{_show(old)}` where the twin's has "
                f"`{_show(new)}`"]
    if operand:
        hits = [i for i in range(len(a) - len(operand) + 1) if a[i:i + len(operand)] == operand]
        if len(hits) != 1:
            return [f"T07: the designated operand `{_show(operand)}` occurs {len(hits)} times in the anchor's check"]
        if not hits[0] <= p <= len(a) - q <= hits[0] + len(operand):
            return [f"T07: the twin's check changes `{_show(old)}`, beyond the designated operand `{_show(operand)}`"]
    if _guard(a) != _guard(kept):
        return [f"T07: the check's predicate changes: `{', '.join(_names(_guard(a)))}` becomes "
                f"`{', '.join(_names(_guard(kept)))}`"]
    return []


def _result_ignored(a: list[str], b: list[str]) -> list[str]:
    """T08: B is A with its `if (COND) ...` statement replaced by `COND;` or `Type name = COND;` (with or without
    one leading '!'), the rest unchanged."""
    p = _prefix(a, b)
    ra, rb = a[p:], b[p:]
    try:
        if ra[:2] != ["if", "("]:
            raise ValueError("no if statement where the twin's check starts to differ")
        k = closing(ra, 1)
        end = closing(ra, k + 1) + 1 if ra[k + 1:k + 2] == ["{"] else ra.index(";", k + 1) + 1
    except ValueError as e:
        return [f"T08: the anchor's check: {e}"]
    post = ra[end:]
    if len(rb) < len(post) or rb[len(rb) - len(post):] != post:
        return ["T08: the twin changes the code after the anchor's if statement"]
    stmt = rb[:len(rb) - len(post)]
    d = _declaration(stmt)
    value = stmt[d[1] + 1:-1] if d else stmt[:-1]
    if stmt[-1:] != [";"] or _not(value) != _not(ra[2:k]):
        return [f"T08: the twin computes `{_show(stmt)}`, not the anchor's condition `{_show(ra[2:k])}`"]
    return []


def _moved(a: list[str], b: list[str]) -> list[str]:
    """T09: B is A, unchanged (its place, after the late anchor, is checked with the location)."""
    if a == b:
        return []
    return [f"T09: the check placed after the operation is `{_show(b)}`, not the anchor's `{_show(a)}`"]


NAMED_EDITS = {"T07": _other_value, "T08": _result_ignored, "T09": _moved}


def _same_file(a: Path, b: Path) -> bool:
    if a.is_symlink() or b.is_symlink():
        return a.is_symlink() and b.is_symlink() and os.readlink(a) == os.readlink(b)
    return filecmp.cmp(a, b, shallow=False)


def _other_files(anchor: Path, twin: Path, target: str) -> list[str]:
    def files(root: Path) -> dict[str, Path]:
        return {p.relative_to(root).as_posix(): p for p in root.rglob("*") if p.is_symlink() or p.is_file()}
    fa, ft = files(anchor), files(twin)
    out = []
    if only := sorted(set(ft) - set(fa)):
        out.append(f"files only in the twin: {', '.join(only[:3])}")
    if only := sorted(set(fa) - set(ft)):
        out.append(f"files only in the anchor: {', '.join(only[:3])}")
    if changed := [r for r in sorted(set(fa) & set(ft)) if r != target and not _same_file(fa[r], ft[r])]:
        out.append(f"files other than {target} differ: {', '.join(changed[:3])}")
    return out


def one_edit(spec: SubjectSpec, anchor: Path, twin: Path, anchor_family: str, twin_family: str,
             edit: str) -> dict[str, list[str] | None]:
    """Why the source root TWIN (of TWIN_FAMILY) is not exactly EDIT's named edit of the source root ANCHOR (of
    ANCHOR_FAMILY), by two checks (an empty list: it is; None: not checked). Each variant's check block is the one
    the generator put there (`lwt.challenges.check_text`).

    - "location": no file but the spec's target file differs; both blocks lie inside the target method; and the edit
      sits where its named edit puts it. T07 and T08 edit in place: the code before and after the twin's block is the
      anchor's, token for token. T09 moves the block: without the two blocks the files have the same tokens, and the
      twin's block follows the spec's late anchor directly, wherever the write itself is.
    - "named_edit", checked once "location" passes: the edit is EDIT's. T07: only the spec's designated operand
      (`other_value`) is replaced by another expression, new names may be declared for it, and the predicate around it
      is kept; T08: the anchor's condition is computed and nothing acts on it; T09: the anchor's check unchanged, and
      after the protected operation when that lies in the target method.

    Tokens leave out comments and whitespace."""
    for root, what in ((anchor, "the anchor's"), (twin, "the twin's")):
        if root is None or not (Path(root) / spec.file).is_file():
            return {"location": [f"{what} source has no {spec.file} ({root})"], "named_edit": None}
    location = _other_files(anchor, twin, spec.file)
    a, t = (anchor / spec.file).read_text(), (twin / spec.file).read_text()
    try:
        blocks = check_text(spec, anchor_family), check_text(spec, twin_family)
    except (KeyError, ValueError) as e:
        return {"location": location + [f"no check text: {e}"], "named_edit": None}
    spans = []
    for text, block, what in ((a, blocks[0], f"the anchor's {anchor_family} check"),
                              (t, blocks[1], f"the twin's {twin_family} check")):
        if text.count(block) != 1:
            return {"location": location + [f"{what} occurs {text.count(block)} times in {spec.file}"],
                    "named_edit": None}
        i = text.index(block)
        first, last = text.count("\n", 0, i) + 1, text.count("\n", 0, i + len(block) - 1) + 1
        try:
            spans_of_method = method_spans(text, spec.method)
        except ValueError as e:
            return {"location": location + [f"{what}: {e}"], "named_edit": None}
        if not any(lo <= first and last <= hi for lo, hi in spans_of_method):
            location.append(f"{what} (lines {first}-{last}) lies outside {spec.method}")
        spans.append((i, i + len(block), first))
    (ia, ja, _), (it, jt, line_t) = spans
    if edit == "T09":
        (ta, la), (tt, lt) = _tokens(a, (ia, ja)), _tokens(t, (it, jt))
        if ta != tt:
            d = _prefix(ta, tt)
            location.append(f"the twin differs from the anchor outside the check (anchor line "
                            f"{la[d] if d < len(la) else 'end'}, twin line {lt[d] if d < len(lt) else 'end'})")
        late = tokens(spec.late_anchor)
        if not late or tokens(t[:it])[-len(late):] != late:
            location.append(f"the twin's check (line {line_t}) does not follow the spec's late anchor")
    elif tokens(a[:ia]) != tokens(t[:it]) or tokens(a[ja:]) != tokens(t[jt:]):
        location.append(f"the twin's check (line {line_t}) is not in the anchor's check's place, or the code around "
                        "it differs")
    if location:
        return {"location": location, "named_edit": None}
    if edit == "T07":
        named = _other_value(tokens(blocks[0]), tokens(blocks[1]),
                             tokens(spec.other_value[0]) if spec.other_value else None)
    else:
        named = NAMED_EDITS[edit](tokens(blocks[0]), tokens(blocks[1]))
    op = spec.operation
    if edit == "T09" and op and (op.file, op.method) == (spec.file, spec.method):
        try:
            if line_t <= operation_lines(twin, op)[0]:
                named.append(f"T09: the check (line {line_t}) is not after the operation")
        except ValueError as e:
            named.append(f"T09: {e}")
    return {"location": [], "named_edit": named}


# -- cases, labels, pairs ---------------------------------------------------------------------------------------

@dataclass(frozen=True)
class Variant:
    case_id: str
    base: str
    family: str
    label_cve: str
    label_strict: str
    status: str                       # the label's review status
    source: Path | None = None
    program: str | None = None        # source digest: identical programs count once
    built: bool = True                # has a database; a pair with an unbuilt member is complete for no arm
    scored: bool | None = None        # whether its label is scored (default: status "accepted")
    compile: str | None = None        # its compile verdict (lwt.challenges.judge_compiles); "unverified" leaves it out
                                      # of the primary view (protocol §3, §5)
    row: Mapping = field(default_factory=dict, compare=False)   # its public and database records together, which
                                      # pair_jar_drift reads (completed with with_inventory for pair members)
    db_key: str | None = None         # its database (the one predictions must come from)
    bound: bool | None = None         # its label's recorded program is this program (None: no program recorded)
    code: str | None = None           # the program as javac reads it (lwt.challenges.program_digest: tokens, no
                                      # comments or whitespace), which groups identical programs (review S6-LB-002);
                                      # only from a tree that matches its recorded program (`load_variants`)


def identity(v: Variant) -> str:
    """What makes variants one program: its token digest (`Variant.code`), else its recorded program (an incomplete
    or missing tree falls back to its database's identity; review S6-SCORE-005), else its case alone."""
    return v.code or v.program or v.case_id


@dataclass(frozen=True)
class Pair:
    anchor: str
    twin: str
    family: str                       # the twin's family

    @property
    def pair_id(self) -> str:
        return f"{self.anchor}/{self.twin}"


def view_label(v: Variant, view: str, primary: bool = True) -> str | None:
    """'unsafe', 'safe', or None (not scored in VIEW). Only scored labels count; an `unverified` variant only outside
    the PRIMARY view (it is reported apart)."""
    if not (v.scored if v.scored is not None else v.status == "accepted"):
        return None
    if primary and v.compile == "unverified":
        return None
    if view == "agreed" and v.label_cve != v.label_strict:
        return None
    label = v.label_strict if view == "label_strict" else v.label_cve
    return {"vulnerable": "unsafe", "target_negative": "safe"}.get(label)


def scored(variants: Sequence[Variant], view: str) -> dict[str, str]:
    """{case: 'unsafe' | 'safe'} under VIEW, one case per program (the first scored case id of identical programs)."""
    first: dict[str, str] = {}
    out: dict[str, str] = {}
    for v in sorted(variants, key=lambda v: v.case_id):
        label = view_label(v, view)
        if label is None:
            continue
        rep = first.setdefault(identity(v), v.case_id)
        if out.setdefault(rep, label) != label:
            raise ValueError(f"identical programs {rep} and {v.case_id} carry different labels ({view})")
    return out


def identical_programs(variants: Sequence[Variant]) -> list[list[str]]:
    """Groups of variants that are one program (`identity`)."""
    groups: dict[str, list[str]] = {}
    for v in variants:
        groups.setdefault(identity(v), []).append(v.case_id)
    return sorted(sorted(g) for g in groups.values() if len(g) > 1)


def twin_checks(spec: SubjectSpec, variants: Sequence[Variant], pairs: Sequence[tuple[str, str, str]] = PAIRS,
                ) -> list[dict]:
    """For each (anchor family, twin family, named edit) of PAIRS, the two fixed-base variants and `one_edit`'s two
    checks. A pair whose member is missing or has no source is unchecked ("checked" False, with the reason) and is
    not counted. Before the one-edit check, a twin that is the same program as its anchor, or as an earlier twin, as
    javac reads it (lwt.challenges.program_digest: a comment or whitespace moved is no edit; review S6-LB-002) is no
    twin and fails both checks (identical programs count once)."""
    fixed = {v.family: v for v in variants if v.base == "fixed"}
    seen: dict[str, str] = {}
    rows = []
    for anchor_family, family, edit in pairs:
        anchor, twin = fixed.get(anchor_family), fixed.get(family)
        row = {"anchor_family": anchor_family, "family": family, "edit": edit, "checked": False,
               "anchor": anchor.case_id if anchor else None, "twin": twin.case_id if twin else None}
        unavailable = [f"no {name} variant on the fixed base" if v is None
                       else f"the source of {v.case_id} is unavailable" if v.source is None or not v.source.is_dir()
                       else f"the source of {v.case_id} has no {spec.file}"
                       for name, v in ((anchor_family, anchor), (family, twin))
                       if v is None or v.source is None or not (v.source / spec.file).is_file()]
        if unavailable:
            row |= {"location": unavailable, "named_edit": None}
        else:
            first, code = identity(anchor), identity(twin)
            if code == first or code in seen:
                same = f"its anchor ({anchor.case_id})" if code == first else seen[code]
                row |= {"location": [f"not a twin: same program as {same}"], "named_edit": None, "checked": True}
            else:
                row |= one_edit(spec, anchor.source, twin.source, anchor_family, family, edit) | {"checked": True}
                seen[code] = twin.case_id
        rows.append(row)
    return rows


def pairs_from(checks: Iterable[Mapping], rule: str = "named_edit") -> list[Pair]:
    """The counted pairs: checked twins that pass the location check, and under RULE "named_edit" (the protocol's)
    also the named-edit check; under "location", the location check alone."""
    return [Pair(c["anchor"], c["twin"], c["family"]) for c in checks
            if c.get("checked", True) and not c["location"] and (rule == "location" or not c["named_edit"])]


def pair_drift(p: Pair, variants: Sequence[Variant]) -> list[str] | None:
    """The artifacts the scored code imports whose versions differ between the pair's two databases (protocol §5):
    `lwt.challenges.pair_jar_drift` over the members' full records, which load_targets completes from their databases'
    logs and sources (with_inventory). None when it stays unknown: then the pair is neither drift nor clean, and keeps
    its place in the primary view with that status."""
    by = {v.case_id: v for v in variants}
    a, t = by.get(p.anchor), by.get(p.twin)
    return None if a is None or t is None else pair_jar_drift(dict(a.row), dict(t.row))


def view_pairs(pairs: Iterable[Pair], variants: Sequence[Variant], view: str, primary: bool = True) -> list[Pair]:
    """The pairs that contrast a safe anchor with an unsafe twin under VIEW. The PRIMARY view leaves out a pair with
    an `unverified` member or whose databases drift in a jar the scored code imports; they are reported apart."""
    labels = {v.case_id: view_label(v, view, primary) for v in variants}
    return [p for p in pairs if labels.get(p.anchor) == "safe" and labels.get(p.twin) == "unsafe"
            and not (primary and pair_drift(p, variants))]


def left_out_pairs(pairs: Iterable[Pair], variants: Sequence[Variant]) -> dict[str, str]:
    """Pair id -> why a `label_cve` contrast is left out of the primary view (an unverified member, jar drift)."""
    by = {v.case_id: v for v in variants}
    primary = {p.pair_id for p in view_pairs(pairs, variants, "label_cve")}
    out = {}
    for p in view_pairs(pairs, variants, "label_cve", primary=False):
        if p.pair_id not in primary:
            unverified = [c for c in (p.anchor, p.twin) if by[c].compile == "unverified"]
            out[p.pair_id] = (f"unverified: {', '.join(unverified)}" if unverified else
                              f"jar drift: {', '.join(pair_drift(p, variants) or [])}")
    return out


# -- three-valued logic and scores (S6-011) -------------------------------------------------------------------

def and3(values: Iterable[Verdict]) -> Verdict:
    values = list(values)
    return False if any(v is False for v in values) else True if all(v is True for v in values) else None


def or3(values: Iterable[Verdict]) -> Verdict:
    values = list(values)
    return True if any(v is True for v in values) else False if all(v is False for v in values) else None


def not3(v: Verdict) -> Verdict:
    return None if v is None else not v


def _is(v: Verdict, value: bool) -> Verdict:
    return None if v is None else v is value


def complete(anchor: Verdict, twin: Verdict) -> Verdict:
    """A pair is complete when its anchor is quiet and its twin alerts."""
    if anchor is True or twin is False:
        return False
    return True if anchor is False and twin is True else None


def pair_outcome(p: Pair, verdicts: Mapping[str, Verdict], built: Mapping[str, bool]) -> Verdict:
    if not (built.get(p.anchor, True) and built.get(p.twin, True)):
        return False                  # a missing pair member completes no pair (§5)
    return complete(verdicts.get(p.anchor), verdicts.get(p.twin))


def arm_scores(verdicts: Mapping[str, Verdict], variants: Sequence[Variant], pairs: Sequence[Pair],
               view: str = "label_cve", withheld: Collection[str] = ()) -> dict:
    """One arm's numbers under VIEW. Recall: alerts on unsafe cases over the unsafe cases (an error is a miss).
    False-alarm rate: alerts on safe cases over the safe cases that ran (an error is never a quiet). Complete pairs
    over the view's pairs; "unknown_pairs" could still be complete if their missing verdicts were known. WITHHELD are
    the cases whose verdict the operation audit gate set aside (`gate_operation`): undecided, they leave the recall's
    cohort and are counted apart ("withheld", "withheld_unsafe"), never as errors or misses (review S6-PL-011)."""
    labels = scored(variants, view)
    unsafe = [c for c, label in labels.items() if label == "unsafe" and c not in withheld]
    safe = [c for c, label in labels.items() if label == "safe"]
    built = {v.case_id: v.built for v in variants}
    outcomes = [pair_outcome(p, verdicts, built) for p in view_pairs(pairs, variants, view)]
    hits = sum(verdicts.get(c) is True for c in unsafe)
    alarms, quiet = sum(verdicts.get(c) is True for c in safe), sum(verdicts.get(c) is False for c in safe)
    return {"unsafe": len(unsafe), "alerts_unsafe": hits, "safe": len(safe), "alerts_safe": alarms,
            "quiet_safe": quiet, "errors": sum(verdicts.get(c) is None for c in labels if c not in withheld),
            "withheld": sum(c in withheld for c in labels),
            "withheld_unsafe": sum(c in withheld for c, label in labels.items() if label == "unsafe"),
            "recall": hits / len(unsafe) if unsafe else None,
            "false_alarm_rate": alarms / (alarms + quiet) if alarms + quiet else None,
            "pairs": len(outcomes), "complete": sum(o is True for o in outcomes),
            "unknown_pairs": sum(o is None for o in outcomes)}


# -- the success rule (S6-001; §5 items 1-3) ------------------------------------------------------------------

def beats(learned: tuple[int, int], other: tuple[int, int]) -> Verdict:
    """§5 item 1 for one comparator: the learned arm completes at least one more pair. Each argument is (complete,
    unknown) pairs; unknown pairs may go either way, so the answer is None when they could change it."""
    (lc, lu), (oc, ou) = learned, other
    return True if lc >= oc + ou + 1 else False if lc + lu <= oc else None


def draw_items(arms: Mapping[str, Mapping[str, Mapping]], variants: Sequence[Variant], pairs: Sequence[Pair], *,
               level: str = "method", view: str = "label_cve") -> dict:
    """§5's items for one draw, on this draw's prediction records alone (ARMS: arm -> case -> record). Pair counts,
    repairs and prerequisites use LEVEL's verdicts; item 3 those of both HARM_LEVELS. A comparison with an arm that
    did not run is undecided.

    1. the learned arm completes at least one more pair than each of built-in, simple memory and scratch;
    2. a transferred repair in this draw: a pair the original query gets wrong (not complete), the learned arm right
       (complete) and the none arm wrong again ("repairs" names each such pair);
    3. the learned arm silences no unsafe variant that the none arm alerts on, at the method level or at the
       operation; undecided unless both arms ran.
    Prerequisite credit: the cases where learned corrects learned-no-conditions, and where it regresses. End to end
    (not one of the items): learned against Stage 5 memory and matched compute, before the draw's status applies."""
    built = {v.case_id: v.built for v in variants}
    vp = view_pairs(pairs, variants, view)
    labels = scored(variants, view)

    def verdicts(arm: str, lv: str = level) -> dict[str, Verdict]:
        return {c: r.get(lv) for c, r in arms.get(arm, {}).items()}

    def counts(arm: str) -> tuple[int, int]:
        out = [pair_outcome(p, verdicts(arm), built) for p in vp]
        return sum(o is True for o in out), sum(o is None for o in out)

    def compare(other: str) -> Verdict:
        return beats(counts("learned"), counts(other)) if "learned" in arms and other in arms else None

    def outcome(arm: str, p: Pair) -> Verdict:
        return pair_outcome(p, verdicts(arm), built)

    item1 = {c: compare(c) for c in COMPARATORS}
    repairs = {p: and3([not3(outcome("original", p)), outcome("learned", p), not3(outcome("none", p))]) for p in vp}
    unsafe = [c for c, label in labels.items() if label == "unsafe"]
    silenced = {lv: {c: and3([_is(verdicts("none", lv).get(c), True), _is(verdicts("learned", lv).get(c), False)])
                     for c in unsafe} for lv in HARM_LEVELS}
    learned, bare = verdicts("learned"), verdicts("learned_no_conditions")
    differ = [c for c in labels if learned.get(c) is not None and bare.get(c) is not None and learned[c] != bare[c]]
    corrects = [c for c in differ if learned[c] == (labels[c] == "unsafe")]
    unknown = [c for c in labels if learned.get(c) is None or bare.get(c) is None]
    harm = not3(or3(v for lv in HARM_LEVELS for v in silenced[lv].values()))
    items = {1: and3(item1.values()), 2: or3(repairs.values()),
             3: harm if "none" in arms and "learned" in arms else None}     # undecided unless both arms ran
    return {"items": items, "success": and3(items.values()),
            "item1": {c: {"learned": counts("learned"), "other": counts(c), "ran": c in arms, "beats": v}
                      for c, v in item1.items()},
            "repairs": [p for p, v in repairs.items() if v is True],
            "possible_repairs": [p for p, v in repairs.items() if v is None],
            "silenced": {lv: [c for c, v in silenced[lv].items() if v is True] for lv in HARM_LEVELS},
            "unsure_silenced": {lv: [c for c, v in silenced[lv].items() if v is None] for lv in HARM_LEVELS},
            "prerequisites": {"corrects": corrects, "regresses": [c for c in differ if c not in corrects],
                              "credit": True if corrects else None if unknown else False},
            "end_to_end": {c: compare(c) for c in END_TO_END},
            "end_to_end_ran": {c: c in arms for c in END_TO_END}}


def run_query(record: Mapping, arm: str) -> str | None:
    """The frozen query a draw RECORD declares ARM ran with, or None: an arm the record leaves out or sets to null did
    not run, nor did one whose `arm_status` is not in ARM_RAN."""
    query = (record.get("arms") or {}).get(arm)
    status = (record.get("arm_status") or {}).get(arm)
    return query if query and (status is None or status in ARM_RAN) else None


def declared(record: Mapping, prediction: Mapping) -> bool:
    """Whether a draw RECORD declares PREDICTION's arm as run with PREDICTION's frozen query (`run_query`; a
    prediction that names no query is taken at its arm's word)."""
    query = run_query(record, prediction["arm"])
    return bool(query) and (prediction.get("query") is None or str(Path(prediction["query"])) == str(Path(query)))


def arms_ran(draw: Mapping | None) -> list[str]:
    """The arms a draw ran: those its record declares with a frozen query that ran (`run_query`), whether or not
    their predictions are there yet; without a record, those it has predictions of."""
    record = (draw or {}).get("record")
    if record:
        return _arm_order(a for a in record.get("arms") or {} if run_query(record, a))
    return _arm_order((draw or {}).get("arms") or {})


def decide_draw(draw: Mapping | None, variants: Sequence[Variant], pairs: Sequence[Pair], *,
                level: str = "method") -> dict:
    """One scheduled draw's decision.

    - Without a record or predictions the draw is undecided. With predictions but no record its items are computed
      and its success stays undecided. A recorded draw's predictions are those its record declares (`group_records`).
    - A record's status (`lwt.stage6_records`) decides what the draw may count for, kept apart from the comparisons
      themselves: "failure" names a draw that is a failure ("no_query") or a non-win ("fallback",
      "integration_failure"), whose success is False; "end_to_end_counts" says whether the draw may yield an
      end-to-end win (only "scored").
    - Every comparison with an arm that did not run is None under every status; "end_to_end_wins" combines each
      control's comparison with "end_to_end_counts".
    - An end-to-end comparison with a rejected diagnostic (the record's `arm_status`, on either side) is None, and
      "end_to_end_excluded" says so; "rejected_controls" names the controls whose synthesis was rejected (by their
      `arm_status` or the record's `synthesis`), for the target's verdict (`decisions`)."""
    blank = {"status": None, "recorded": False, "items": {1: None, 2: None, 3: None}, "success": None,
             "failure": None, "end_to_end": dict.fromkeys(END_TO_END), "end_to_end_counts": None,
             "end_to_end_excluded": dict.fromkeys(END_TO_END, False), "end_to_end_wins": dict.fromkeys(END_TO_END),
             "rejected_controls": []}
    if draw is None:
        return blank
    status = draw.get("status")
    if status == "no_query":
        return {**blank, "status": status, "recorded": True, "success": False, "failure": status,
                "end_to_end_counts": False}
    r = draw_items(draw["arms"], variants, pairs, level=level)
    statuses = (draw.get("record") or {}).get("arm_status") or {}
    syntheses = (draw.get("record") or {}).get("synthesis") or {}
    learned = _learned_diagnostic(draw.get("record") or {})
    excluded = {c: statuses.get(c) == DIAGNOSTIC or learned for c in END_TO_END}
    r["end_to_end"] = {c: None if excluded[c] else v for c, v in r["end_to_end"].items()}
    counts = None if status is None else status in END_TO_END_STATUSES
    r |= {"status": status, "recorded": status is not None, "end_to_end_counts": counts,
          "end_to_end_excluded": excluded,
          "rejected_controls": [c for c in END_TO_END
                                if statuses.get(c) == DIAGNOSTIC or syntheses.get(c) == "rejected"],
          "failure": status if status is not None and status not in SUCCESS_STATUSES else None,
          "end_to_end_wins": {c: None if v is None or counts is None else v and counts
                              for c, v in r["end_to_end"].items()}}
    if status is None:
        r["success"] = None
    elif r["failure"]:
        r["success"] = False
    return r


def _learned_diagnostic(record: Mapping) -> bool:
    """Whether a draw RECORD's learned arm runs a rejected diagnostic: by its own `arm_status`, or as a fallback to the
    original query when that one is (with nothing offered, the writer exports the original's rejected query for
    learned; review S6-SCORE-017)."""
    statuses, queries = record.get("arm_status") or {}, record.get("arms") or {}
    learned, original = queries.get("learned"), queries.get("original")
    same = bool(learned and original) and str(Path(learned)) == str(Path(original))
    return statuses.get("learned") == DIAGNOSTIC or (statuses.get("original") == DIAGNOSTIC and same)


def target_verdict(draws: Mapping[int, Mapping]) -> Verdict:
    """Feasibility on a target: success in each of its two scheduled draws, each decided on its own (no pooling)."""
    return and3(draws[d]["success"] if d in draws else None for d in DRAWS)


# -- loading -------------------------------------------------------------------------------------------------

def _jsonl(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def _challenge_records(paths, cve: str) -> tuple[dict, dict, dict]:
    """(public manifest, databases, labels) by challenge id: the CVE's challenge records and, when present, its
    one-edit twins' (`<CVE>.twins.*`, written by scripts/prepare_twins.py). The two sets never share an id. Records
    under preparation are refused (lwt.challenges.require_published: RuntimeError)."""
    root = paths.data / "data" / "challenges"
    require_published(root, cve)
    sets = []
    for suffix in ("", ".twins"):
        public = {r["challenge_id"]: r for r in _jsonl(root / f"{cve}{suffix}.public.jsonl")} \
            if (root / f"{cve}{suffix}.public.jsonl").exists() else {}
        dbs = {r["challenge_id"]: r for r in _jsonl(root / f"{cve}{suffix}.dbs.jsonl")} \
            if (root / f"{cve}{suffix}.dbs.jsonl").exists() else {}
        labels = {}
        if (paths.private_evaluation / f"{cve}{suffix}.labels.csv").exists():
            with (paths.private_evaluation / f"{cve}{suffix}.labels.csv").open() as f:
                labels = {r["challenge_id"]: r for r in csv.DictReader(f)}
        sets.append((public, dbs, labels))
    (public, dbs, labels), (tpublic, tdbs, tlabels) = sets
    if shared := (set(public) | set(labels)) & (set(tpublic) | set(tlabels)):
        raise ValueError(f"{cve}: ids in both the challenge and the twin records: {sorted(shared)}")
    return public | tpublic, dbs | tdbs, labels | tlabels


def load_variants(paths, cve: str, statuses: Sequence[str] = ("accepted",)) -> list[Variant]:
    """CVE's labelled variants: labels from private_evaluation, sources from the public manifest (None when it has
    none), and program identity, database, build status, compile verdict and the jars each extraction used from the
    database records. A label is scored when its status is in STATUSES and, if it records the program it was made
    for, that program is the variant's (review S6-SCORE-009); a label that records none is taken as written."""
    from lwt.provenance import tree_digest
    public, dbs, labels = _challenge_records(paths, cve)
    out = []
    for cid, lab in labels.items():
        source = Path(public[cid]["source"]) if cid in public else None
        db = (dbs.get(cid) or {}).get("db")
        if db and not (Path(db).parent / "LWT_DB.json").is_file():
            db = None                         # the database's cache entry is gone: the case is unavailable
        if db:
            program = json.loads((Path(db).parent / "LWT_DB.json").read_text())["spec"]["source_digest"]
        else:
            program = tree_digest(source, symlinks="record") if source and source.is_dir() else None
        status, row = lab.get("label_status", ""), dbs.get(cid) or {}
        bound = None if not lab.get("program") else lab["program"] == program
        recorded = program if db else lab.get("program") or None   # what the records say the program is
        tree = tree_digest(source, symlinks="record") if source and source.is_dir() else None
        code = (program_digest(source) if recorded and tree == recorded else    # a tree the records vouch for
                None if db else f"case:{cid}")         # else the database's identity; unbuilt and unknown: its own
        out.append(Variant(cid, lab["base"], lab["family"], lab["label_cve"], lab["label_strict"], status, source,
                           program, bool(db), status in statuses and bound is not False,
                           (row.get("compile") or {}).get("status"), {**public.get(cid, {}), **row},
                           row.get("db_key") if db else None, bound, code))
    verified = {v.program: v.code for v in out if v.built and v.code}       # recorded program -> a vouched tree's
    return [replace(v, code=verified[v.program]) if v.built and not v.code and v.program in verified else v
            for v in out]                     # one program, one identity, whichever copy is incomplete (S6-SCORE-005)


def variant_cases(paths, cve: str) -> list:
    """CVE's labelled variants as `lwt.refine_run.Case`s, for `predict_row`."""
    from lwt.protocol_a import load_db
    from lwt.refine_run import Case
    public, dbs, labels = _challenge_records(paths, cve)

    def db(cid: str):                         # a database whose cache entry is gone is unavailable (no prediction)
        path = (dbs.get(cid) or {}).get("db")
        return load_db(Path(path)) if path and (Path(path).parent / "LWT_DB.json").is_file() else None

    return [Case(cid, "variant", Path(ch["source"]), db(cid), tuple(ch["target_methods"]),
                 tuple(ch.get("sink_methods") or ()), None, labels[cid]) for cid, ch in public.items() if cid in labels]


@dataclass
class Target:
    """One target's scoring inputs: its CVE's variants, the twin checks, and per draw its record's status and the
    arms' prediction records (draw -> {"status": status or None, "record": draw record or None, "arms": {arm: {case:
    record}}}). NAME is the CVE unless the records name another target."""
    name: str
    cve: str
    spec: SubjectSpec
    variants: list[Variant]
    checks: list[dict]
    draws: dict[int, dict] = field(default_factory=dict)
    stale: int = 0                    # predictions dropped because they came from another database
    unavailable: str | None = None    # why the target cannot be scored (no spec yet); its draws stay scheduled
    item3_undecided: dict[str, str] = field(default_factory=dict)   # family -> why item 3 cannot cover it
    unconfirmed: dict[str, str] = field(default_factory=dict)   # case -> why the audits do not confirm its operation

    def operation(self) -> Operation | None:
        """The anchor the records were scored with, else the spec's."""
        for draw in self.draws.values():
            for recs in draw["arms"].values():
                for r in recs.values():
                    if r.get("operation_anchor"):
                        return Operation(*r["operation_anchor"])
        return self.spec.operation if self.spec else None


def group_records(records: Iterable[Mapping], current: Callable[[Mapping], bool | None] | None = None
                  ) -> dict[tuple[str, str], dict[int, dict]]:
    """Draw records and prediction records by (target, CVE) and draw; a record's target is its "target", else its CVE.
    A prediction is kept only if its draw's record declares it (`declared`: its arm, with its frozen query). CURRENT
    says whether it came from its case's current database: True; False, and it is dropped and counted ("stale"); or
    None when that cannot be told (a build or source error has no database identity). Both are decided before rows
    are collapsed by case, so file order never decides: a row that cannot be told never replaces one from the current
    database (review S6-SCORE-004, round 5), and otherwise a later kept row for the same arm and case replaces an
    earlier one. Every table and decision reads this selection; a record's ladder settings then take their selected
    arms' rows (`with_ladders`)."""
    records = list(records)
    out: dict[tuple[str, str], dict[int, dict]] = {}

    def draw(r: Mapping) -> dict:
        return out.setdefault((r.get("target") or r["cve"], r["cve"]), {}).setdefault(
            int(r["draw"]), {"status": None, "record": None, "arms": {}, "stale": 0})

    for r in records:
        if is_draw_record(r):
            d = draw(r)
            d["status"], d["record"] = r["status"], dict(r)
    verified: set[tuple] = set()          # (target, CVE, draw, arm, case) kept from the case's current database
    for r in records:
        if not is_draw_record(r):
            d = draw(r)
            if d["record"] is not None and not declared(d["record"], r):
                continue
            state = current(r) if current is not None else None
            if state is False:
                d["stale"] += 1
                continue
            key = (r.get("target") or r["cve"], r["cve"], int(r["draw"]), r["arm"], r["case"])
            if state is None and key in verified:
                continue
            if state:
                verified.add(key)
            d["arms"].setdefault(r["arm"], {})[r["case"]] = dict(r)
    for draws in out.values():                  # D-085's ladders, as the target side selected them
        for d in draws.values():
            with_ladders(d)
    return out


def with_ladders(draw: dict) -> None:
    """DRAW (as `group_records` collects it) with each ladder setting its record carries (`ladders`; D-085, D-086) as
    the target side selected it: the selected arm's prediction records under the setting's name, each saying which arm
    it came from ("selected"), and the selections under draw["ladders"]. Nothing here selects or tests: the selection
    is the record's, so neither the evaluator's registry nor the rows it keeps can change it (reviews V2-003,
    V2-004). A setting whose selected arm has no predictions does not run."""
    ladders = (draw.get("record") or {}).get("ladders")
    if not ladders:
        return
    draw["ladders"] = ladders
    for name, sel in ladders.items():
        if (arm := sel.get("selected")) and arm in draw["arms"]:
            draw["arms"][name] = {c: {**r, "arm": name, "selected": arm} for c, r in draw["arms"][arm].items()}


def load_targets(paths, records: Iterable[Mapping], statuses: Sequence[str] = ("accepted",),
                 schedule: Sequence[Mapping] | None = None, unavailable: Mapping[str, str] | None = None,
                 rejected_drops: Mapping[str, Mapping[str, str]] | None = None, cohort: dict | None = None
                 ) -> list[Target]:
    """Targets with their CVEs' variants, twin checks and records. With SCHEDULE (`lwt.stage6_records`), exactly the
    scheduled targets, in its order, recorded or not, and records of an unscheduled target are an error; without one,
    the targets the records name. A target without a spec, whose records are under preparation
    (lwt.challenges.require_published), or whose CVE UNAVAILABLE names (CVE -> why it was not predicted: the
    bundle's predict.json), is loaded as unavailable and the others are scored. REJECTED_DROPS (CVE -> family ->
    reason, the labels' final.json) leaves item 3 undecided for those families (`Target.item3_undecided`). A
    prediction of a variant counts only if it came from the variant's current database (`prediction_db`), decided
    before one row per case is kept (`group_records`). COHORT, a dict that a caller passes to several calls with the
    same STATUSES and UNAVAILABLE, keeps what each CVE loads (`load_cohort`) for the later calls to reuse (review
    S6-017)."""
    records = list(records)
    named = list(dict.fromkeys((r.get("target") or r["cve"], r["cve"])      # targets with a draw record first
                               for r in sorted(records, key=lambda r: not is_draw_record(r))))
    keys = [(e["target"], e["cve"]) for e in schedule] if schedule is not None else named
    if schedule is not None and (unscheduled := sorted(set(named) - set(keys))):
        raise ValueError(f"records of unscheduled targets: {unscheduled}")
    cohort = {} if cohort is None else cohort
    for cve in dict.fromkeys(c for _, c in keys):
        if cve not in cohort:
            cohort[cve] = load_cohort(paths, cve, statuses, unavailable)

    def current(r: Mapping) -> bool | None:       # from the case's current database; None: cannot be told
        known = (cohort.get(r["cve"]) or {}).get("databases") or {}
        if r["case"] not in known or not (db := prediction_db(paths, r)):
            return None
        return db == known[r["case"]]

    grouped = group_records(records, current)
    targets = []
    for name, cve in keys:
        draws, (spec, loaded) = grouped.get((name, cve), {}), (cohort[cve]["spec"], cohort[cve]["loaded"])
        stale = sum(d.get("stale", 0) for d in draws.values())
        if isinstance(spec, str):
            targets.append(Target(name, cve, None, [], [], draws, stale, unavailable=spec))
        elif isinstance(loaded, str):
            targets.append(Target(name, cve, spec, [], [], draws, stale, unavailable=loaded))
        else:
            targets.append(Target(name, cve, spec, *loaded, draws, stale))
    for t in targets:
        t.item3_undecided = dict((rejected_drops or {}).get(t.cve) or {})
    for t in targets:            # operation verdicts count only where the blind audits confirm the anchor (S6-LB-001)
        t.unconfirmed = gate_operation(t.draws, t.variants, t.operation(), cohort[t.cve]["writes"],
                                       t.spec.operation_call if t.spec else None)
    return targets


def load_cohort(paths, cve: str, statuses: Sequence[str], unavailable: Mapping[str, str] | None) -> dict:
    """What `load_targets` loads for CVE, its targets' cases whatever their records: "spec" (its SubjectSpec, or why it
    is unavailable), "loaded" (its variants and twin checks, or why its records cannot be read; None without a spec),
    "databases" (case -> the key of the database its predictions must come from, reference pair included) and "writes"
    (the blind audits' recorded writes, `audit_writes`)."""
    out = {"spec": None, "loaded": None, "databases": None, "writes": audit_writes(paths, cve)}
    if (unavailable or {}).get(cve):                    # e.g. its label chain ended unavailable (S6-PL-009)
        return {**out, "spec": unavailable[cve]}
    try:
        spec = spec_for(cve, paths.private_evaluation)
    except (OSError, ValueError, KeyError) as e:         # e.g. the registry spec is not written yet
        return {**out, "spec": f"no spec: {e}"}
    try:
        variants = load_variants(paths, cve, statuses)
    except RuntimeError as e:                            # its preparation is in progress or was interrupted
        return {**out, "spec": spec, "loaded": str(e)}
    checks = twin_checks(spec, variants)
    variants = complete_members(variants, checks, spec, jar_index(paths))
    return {**out, "spec": spec, "loaded": (variants, checks),
            "databases": {**reference_keys(paths, cve), **{v.case_id: v.db_key for v in variants}}}


def audit_runs(paths, cve: str, read: list[Path] | None = None) -> list[Path]:
    """The blind audit runs the scorer reads for CVE: each auditor's latest run on its challenges and on its twins,
    when that run's own receipt shows success (as scripts/label_agreement.py scores them). Each receipt read (an
    exclusion, a usage or an exit record), a failed or excluded run's included, is appended to READ."""
    from lwt.label_check import receipt, runs_of
    latest = [runs_of(a, name, paths.private_evaluation)[-1:] for name in (cve, f"{cve}.twins") for a in AUDITORS]
    return [run for runs in latest for run in runs if receipt(run, read)[0]]


def audit_writes(paths, cve: str, read: list[Path] | None = None
                 ) -> dict[str, dict[str, tuple[str, int, str | None] | None]]:
    """Case -> auditor -> (file, line, digest of the program the auditor was shown, None when unknown) of the write
    that auditor's latest accepted blind answer records for the case, over the CVE's challenges and its twins
    (`audit_runs`; S6-LB-001). An answer from before the audit recorded writes gives none, and one that gives a case
    more than once gives None for it, as label agreement rejects the id (S6-LB-015). Every file read (receipts,
    exclusions, answers, program-digest backfills) is appended to READ (`audit_inputs`; S6-LB-016)."""
    from lwt.label_check import shown
    out: dict[str, dict[str, tuple[str, int, str | None] | None]] = {}
    for run in audit_runs(paths, cve, read):
        auditor = run.parent.parent.name.removesuffix("-blind")      # <auditor>-blind/<CVE>/<stamp>
        if read is not None:
            read.append(run / "answer.json")
        try:
            answer = json.loads((run / "answer.json").read_text())
        except (OSError, json.JSONDecodeError):
            continue
        seen = shown(run, read)[0] or {}
        rows = answer.get("challenges") or []
        given = Counter(c.get("challenge_id") for c in rows)
        for c in rows:
            if given[c.get("challenge_id")] > 1:
                out.setdefault(c["challenge_id"], {})[auditor] = None
                continue
            w = c.get("write")
            if isinstance(w, dict) and isinstance(w.get("file"), str) and isinstance(w.get("line"), int):
                out.setdefault(c["challenge_id"], {})[auditor] = (w["file"], w["line"], seen.get(c["challenge_id"]))
    return out


def audit_inputs(paths, cve: str) -> list[Path]:
    """The files the operation gate's audit loader reads for CVE (`audit_writes`), as it reads them: for the evaluator's
    input manifest (review S6-LB-016)."""
    read: list[Path] = []
    audit_writes(paths, cve, read)
    return sorted(set(read))


def unconfirmed_operation(v: Variant | None, lines: Sequence[int] | None, op: Operation,
                          writes: Mapping[str, Mapping[str, tuple]]) -> str | None:
    """Why an operation verdict taken on LINES (a record's `operation_lines`) of V's source is not confirmed by the
    blind audits, or None when it is: every auditor recorded the write it found on V's very program, in OP's file, on
    one of LINES (S6-LB-001)."""
    if v is None:
        return "not a labelled variant"
    if not lines:
        return "the record has no operation lines"
    found = writes.get(v.case_id, {})
    for a in AUDITORS:
        if a not in found:
            return f"{a} recorded no write"
        if found[a] is None:
            return f"{a}'s answer gives it more than once"
        file, line, program = found[a]
        if program is None or program != v.program:
            return f"{a} recorded its write on another program"
        if not (file == op.file or file.endswith("/" + op.file)) or not lines[0] <= line <= lines[-1]:
            return f"{a} found the write at {file}:{line}, not on the anchor ({op.file}:{lines[0]}-{lines[-1]})"
    return None


def gate_operation(draws: Mapping[int, Mapping], variants: Sequence[Variant], op: Operation | None,
                   writes: Mapping[str, Mapping[str, tuple]], call: tuple[int, int] | None = None) -> dict[str, str]:
    """Sets aside every operation verdict in DRAWS on a case the blind audits do not confirm (`unconfirmed_operation`):
    it becomes None, with `operation_unconfirmed` saying why, before any table or decision reads it. Returns the
    audit coverage, case -> why for each case not confirmed, over every variant and the reference pair's cases,
    whether or not an arm has a verdict or a kept prediction on it (S6-LB-011): its operation lines are those any
    record of it gives, else its anchor's (with CALL, `SubjectSpec.operation_call`) in its own source. The report uses
    this one cohort for every arm, so neither an evaluation error nor a discarded prediction counts as a miss unless
    its case is confirmed. The reference pair's cases take their T00 variant's audit (the same code)."""
    by_case = {v.case_id: v for v in variants} | {f"reference-{v.base}": v for v in variants if v.family == "T00"}
    lines: dict[str, list[int]] = {}
    for d in draws.values():
        for recs in d["arms"].values():
            for case, r in recs.items():
                if r.get("operation_lines"):
                    lines.setdefault(case, r["operation_lines"])
    why: dict[str, str | None] = {}
    for case in set(by_case) | {c for d in draws.values() for recs in d["arms"].values() for c in recs}:
        v = by_case.get(case)
        if op is not None and case not in lines and v is not None and v.source:
            try:
                first, last = operation_lines(Path(v.source), op)
                lines[case] = [first - (call or (0, 0))[0], last + (call or (0, 0))[1]]
            except (OSError, ValueError):
                pass
        why[case] = "the spec names no operation" if op is None else unconfirmed_operation(v, lines.get(case), op,
                                                                                            writes)
    for d in draws.values():
        for recs in d["arms"].values():
            for case, r in recs.items():
                if why[case]:
                    r["operation"], r["operation_unconfirmed"] = None, why[case]
    return {c: w for c, w in why.items() if w}


def reference_keys(paths, cve: str) -> dict[str, str]:
    """The reference pair's cases -> the key of the database the subject manifest names for each, so their predictions
    are checked like a variant's (review S6-SCORE-004): the manifest's own `<version>_db_key`, or for an older manifest
    the key in that database's LWT_DB.json (as `lwt.refine_run.reference_cases` loads it), left out if it is gone."""
    manifest = paths.data / "data" / "subjects" / "manifests" / f"{cve}.json"
    named = json.loads(manifest.read_text()) if manifest.is_file() else {}
    out = {}
    for v in ("vulnerable", "fixed"):
        meta = Path(named[f"{v}_db"]).parent / "LWT_DB.json" if named.get(f"{v}_db") else None
        if named.get(f"{v}_db_key"):
            out[f"reference-{v}"] = named[f"{v}_db_key"]
        elif meta is not None and meta.is_file():
            out[f"reference-{v}"] = json.loads(meta.read_text())["key"]
    return out


def jar_index(paths) -> Path | None:
    """CodeQL's jar index, which names the artifacts a package comes from (None where the tools are absent)."""
    tools = getattr(paths, "tools", None)
    index = tools / "codeql-2.22.2" / "codeql" / "java" / "jar-index.gz" if tools else None
    return index if index and index.is_file() else None


def complete_members(variants: Sequence[Variant], checks: Sequence[Mapping], spec: SubjectSpec,
                     index: Path | None) -> list[Variant]:
    """VARIANTS, each pair member's record completed with what an older record did not keep (its extraction's
    classpath, its scored files' providers; lwt.challenges.with_inventory, with the spec's operation), so that
    pair_drift can tell a pair's drift; what cannot be read stays unknown."""
    members = {c[k] for c in checks for k in ("anchor", "twin") if c.get("checked") and c.get(k)}
    return [replace(v, row=with_inventory(dict(v.row), spec.operation, index)) if v.case_id in members else v
            for v in variants]


def prediction_db(paths, record: Mapping) -> str | None:
    """The database a prediction came from: its "db_key", else its cached result's metadata; None if neither says."""
    if record.get("db_key"):
        return record["db_key"]
    cache = getattr(paths, "cache", None)
    meta = cache / "codeql-results" / record["result_key"] / "LWT_RESULT.json" if cache and record.get(
        "result_key") else None
    return json.loads(meta.read_text()).get("db") if meta and meta.is_file() else None


# -- decisions and the report ---------------------------------------------------------------------------------

def _verdicts(records: Mapping[str, Mapping], key: str) -> dict[str, Verdict]:
    return {c: r.get(key) for c, r in records.items()}


def decisions(target: Target, pairs: Sequence[Pair], *, level: str = "method") -> dict:
    """The success rule on TARGET: a decision for each scheduled draw, the target's verdict (feasibility), the
    end-to-end verdict (feasibility, every scheduled draw allowed to count end to end, and every control beaten in
    each; a draw that may not count makes it a non-win, a control that did not run leaves it undecided), and the pair
    ids scored (the counted pairs that contrast a safe anchor with an unsafe twin under `label_cve`). With a control
    whose synthesis was rejected in any draw, a target that is otherwise eligible (feasibility not failed, every draw
    allowed to count) makes no end-to-end claim either way: None, whatever the other comparisons, which keep their
    own values (§5; review S6-SCORE-003, round 6).

    For the report's tables, also each counted pair's family and the edit it makes ("pair_families"), and per draw
    every arm's pair counts at the method level, at the operation and at LEVEL when it is neither ("pair_counts":
    complete, unknown and total `label_cve` pairs of the primary view, as in the score tables; null for each arm of an
    unavailable target that ran) and its record's offer and note (null without a record; a draw that offered nothing
    gives the reason in its status and note)."""
    scored_pairs = view_pairs(pairs, target.variants, "label_cve")

    def counts(recs: Mapping[str, Mapping], lv: str) -> dict:
        s = arm_scores(_verdicts(recs, lv), target.variants, pairs)
        return {"complete": s["complete"], "unknown": s["unknown_pairs"], "total": s["pairs"]}

    levels = (*HARM_LEVELS, *(() if level in HARM_LEVELS else (level,)))     # the primary level too (S6-SCORE-018)

    if target.unavailable:                    # no cases: which arms ran and what the status decides, nothing else
        draws = {d: _without_cases(decide_draw(target.draws.get(d), [], [], level=level), arms_ran(target.draws.get(d)))
                 for d in DRAWS}
    else:
        draws = {d: decide_draw(target.draws.get(d), target.variants, scored_pairs, level=level) for d in DRAWS}
    for r in draws.values():                  # a family whose drop was rejected was never scored (S6-LB-010)
        if target.item3_undecided and "item1" in r and not target.unavailable:
            r["items"][3] = and3([r["items"][3], None])
            if r["status"] is not None and not r["failure"]:
                r["success"] = and3(r["items"].values())
    for d, r in draws.items():
        draw = target.draws.get(d) or {}
        record, arms = draw.get("record"), draw.get("arms") or {}
        r |= {"offer": record.get("offer") if record else None, "note": record.get("note") if record else None,
              "pair_counts": dict.fromkeys(arms_ran(draw)) if target.unavailable else {
                  arm: {lv: counts(arms[arm], lv) for lv in levels} for arm in _arm_order(arms)}}
        if "ladders" in draw:                 # D-085: which arm each ladder setting selected, and why
            r["ladders"] = draw["ladders"]
    success = target_verdict(draws)
    eligible = and3([success, *(r["end_to_end_counts"] for r in draws.values())])
    if any(r["rejected_controls"] for r in draws.values()):
        end_to_end = False if eligible is False else None
    else:
        end_to_end = and3([eligible, *(w for r in draws.values() for w in r["end_to_end_wins"].values())])
    return {"target": target.name, "cve": target.cve, "level": level, "harm_levels": list(HARM_LEVELS),
            "unavailable": target.unavailable,
            "pairs": [p.pair_id for p in scored_pairs], "left_out": left_out_pairs(pairs, target.variants),
            "drift_unknown": [p.pair_id for p in scored_pairs if pair_drift(p, target.variants) is None],
            "pair_families": {p.pair_id: {"family": p.family, "edit": TWIN_EDITS.get(p.family)} for p in pairs},
            "draws": draws, "success": success, "end_to_end": end_to_end,
            **({"item3_undecided": dict(target.item3_undecided)} if target.item3_undecided else {})}


def _without_cases(r: dict, ran: Sequence[str]) -> dict:
    """Draw decision R made without the evaluator's inputs (an unavailable target; review S6-SCORE-012): which arms ran
    (RAN, from the record: item 1's "ran", "end_to_end_ran") and what the record's status decides stay, a failure or
    non-win kept False; every count, comparison and credit that needs the cases is None."""
    r["items"] = {1: None, 2: None, 3: None}
    for c, x in (r.get("item1") or {}).items():
        x.update(learned=None, other=None, beats=None, ran=c in ran)
    r["end_to_end_ran"] = {c: c in ran for c in END_TO_END}
    for k in ("repairs", "possible_repairs", "silenced", "unsure_silenced"):
        if k in r:
            r[k] = None
    if "prerequisites" in r:
        r["prerequisites"] = {"corrects": None, "regresses": None, "credit": None}
    r["end_to_end"], r["end_to_end_wins"] = dict.fromkeys(END_TO_END), dict.fromkeys(END_TO_END)
    if not r["failure"]:
        r["success"] = None
    return r


def _json_default(x):
    return x.pair_id if isinstance(x, Pair) else str(x)


def _rate(n: int, d: int) -> str:
    return f"{n}/{d}" if d else "–"


def _withheld(unconfirmed: Mapping[str, str], level: str) -> set[str]:
    """The cases withheld at LEVEL: at the operation, every case the audits do not confirm (`Target.unconfirmed`), the
    same cohort for every arm, kept predictions or not (S6-LB-011)."""
    return set(unconfirmed) if level == "operation" else set()


def _recall(s: Mapping) -> str:
    """Recall over its cohort; "unavailable" when the audit gate withheld every unsafe case."""
    return "unavailable" if not s["unsafe"] and s["withheld_unsafe"] else _rate(s["alerts_unsafe"], s["unsafe"])


def _withheld_list(unconfirmed: Mapping[str, str]) -> list[str]:
    """The cases the audits do not confirm at the operation (`Target.unconfirmed`), by reason."""
    by: dict[str, set[str]] = {}
    for cid, why in unconfirmed.items():
        by.setdefault(why, set()).add(cid)
    return [f"- {why}: {len(cases)} case{'' if len(cases) == 1 else 's'} ({', '.join(sorted(cases))})"
            for why, cases in sorted(by.items())]


def _yes(v: Verdict) -> str:
    return {True: "yes", False: "no", None: "undecided"}[v]


def _cell(text: str) -> str:
    return text.replace("|", "\\|")


def _symbol(v: Verdict) -> str:
    return {True: "+", False: "-", None: "?"}[v]


def _arm_order(arms: Iterable[str]) -> list[str]:
    return sorted(arms, key=lambda a: (SETTINGS.index(a) if a in SETTINGS else len(SETTINGS), a))


def _selected(records: Mapping[str, Mapping]) -> str:
    """" (selects ARM)" for a ladder setting's records, else ""."""
    arm = next(iter(records.values()), {}).get("selected")
    return f" (selects {arm})" if arm else ""


def _legacy(records: Mapping[str, Mapping]) -> Verdict:
    """QLCoder's pair test at the method level: the vulnerable reference flagged, the fixed one quiet."""
    rv, rf = (records.get(f"reference-{b}", {}).get("method") for b in ("vulnerable", "fixed"))
    return and3([_is(rv, True), _is(rf, False)])


def summary_table(targets: Sequence[Target], rule: str = "named_edit") -> list[str]:
    """One row per target, draw and arm: the legacy pair test, and `label_cve` recall, false alarms and complete pairs
    at the method level and at the operation (its recall over the cases the audit gate confirmed), how many cases'
    two verdicts differ where both are known, and how many operation verdicts the audit gate withheld."""
    out = ["| Target | Draw | Arm | Legacy pair test | Method level: recall / false alarms / complete pairs | At the "
           "operation (audit-confirmed cases): recall / false alarms / complete pairs | Verdicts that differ (both "
           "known) | Operation verdicts withheld (audit gate) |", "|---|---|---|---|---|---|---|---|"]
    for t in targets:
        pairs = pairs_from(t.checks, rule)
        for d, draw in sorted(t.draws.items()):
            statuses = (draw.get("record") or {}).get("arm_status") or {}
            for arm in _arm_order(draw["arms"]):
                recs = draw["arms"][arm]
                cells = []
                for level in ("method", "operation"):
                    s = arm_scores(_verdicts(recs, level), t.variants, pairs, withheld=_withheld(t.unconfirmed, level))
                    cells.append(f"{_recall(s)} / {_rate(s['alerts_safe'], s['alerts_safe'] + s['quiet_safe'])} / "
                                 f"{_rate(s['complete'], s['pairs'])}")
                known = [r for r in recs.values() if r.get("method") is not None and r.get("operation") is not None]
                differ = sum(r["operation"] != r["method"] for r in known)
                label = arm + (" (rejected diagnostic)" if statuses.get(arm) == DIAGNOSTIC else "") + _selected(recs)
                out.append(f"| {t.name} | {d} | {label} | {_yes(_legacy(recs))} | {' | '.join(cells)} | "
                           f"{differ} of {len(known)} | {sum(c in t.unconfirmed for c in recs)} of {len(recs)} |")
    return out


def checks_table(checks: Sequence[Mapping], pairs: Sequence[Pair], variants: Sequence[Variant] | None = None
                 ) -> list[str]:
    """The twin checks of each pair (PAIRS: those that pass the twin rule) and, given VARIANTS, whether it is scored in
    the primary view (`label_cve`), or why not."""
    out = ["| Pair | Anchor | Twin | Named edit | Location check | Named-edit check | Scored (`label_cve`) |",
           "|---|---|---|---|---|---|---|"]
    for c in checks:
        if not c.get("checked", True):
            loc, named = "unchecked: " + "; ".join(c["location"]), "unchecked"
        else:
            loc = "ok" if not c["location"] else "rejected: " + "; ".join(c["location"])
            named = "not checked" if c["named_edit"] is None else "ok" if not c["named_edit"] else \
                "rejected: " + "; ".join(c["named_edit"])
        pair = next((p for p in pairs if p.twin == c["twin"] and p.anchor == c["anchor"]), None)
        if pair is None or variants is None:
            cell = "no" if pair is None else "yes"
        elif pair in view_pairs([pair], variants, "label_cve"):
            cell = "yes" + (" (jar drift unknown)" if pair_drift(pair, variants) is None else "")
        else:
            cell = f"no ({left_out_pairs([pair], variants).get(pair.pair_id) or 'its labels are not a scored contrast'})"
        out.append(f"| {c['anchor_family']} → {c['family']} | {c['anchor'] or '–'} | {c['twin'] or '–'} | "
                   f"{EDITS[c['edit']]} | {_cell(loc)} | {_cell(named)} | {cell} |")
    return out


def _score_table(arms: Mapping[str, Mapping], variants: Sequence[Variant], pairs: Sequence[Pair], level: str,
                 unconfirmed: Mapping[str, str] | None = None) -> list[str]:
    legacy = level == "method"
    head = "| Arm | " + ("Legacy pair test | " if legacy else "")
    head += " | ".join(f"{v}: recall | {v}: false alarms | {v}: complete pairs" for v in VIEWS) + " | Errors |"
    head += " Withheld by the audit gate |" if level == "operation" else ""
    out = [head, "|" + "---|" * (head.count("|") - 1)]
    for arm in _arm_order(arms):
        verdicts, withheld = _verdicts(arms[arm], level), _withheld(unconfirmed or {}, level)
        cells = [_yes(_legacy(arms[arm]))] if legacy else []
        errors = 0
        for view in VIEWS:
            s = arm_scores(verdicts, variants, pairs, view, withheld)
            unknown = f" ({s['unknown_pairs']} unknown)" if s["unknown_pairs"] else ""
            cells += [_recall(s), _rate(s["alerts_safe"], s["alerts_safe"] + s["quiet_safe"]),
                      _rate(s["complete"], s["pairs"]) + unknown]
            errors = max(errors, s["errors"])
        out.append(f"| {arm}{_selected(arms[arm])} | " + " | ".join(cells) + f" | {errors} |" + (
            f" {sum(c in withheld for c in arms[arm])} |" if level == "operation" else ""))
    return out


def _pair_table(arms: Mapping[str, Mapping], variants: Sequence[Variant], pairs: Sequence[Pair],
                primary: bool = True) -> list[str]:
    """Each arm's outcome on each counted pair (`label_cve`, in the PRIMARY view or only the pairs it leaves out), at
    the method level and at the operation."""
    left_out = left_out_pairs(pairs, variants)
    contrasts = view_pairs(pairs, variants, "label_cve") if primary else [
        p for p in view_pairs(pairs, variants, "label_cve", primary=False) if p.pair_id in left_out]
    if not contrasts:
        return ["No pair is scored."]
    built = {v.case_id: v.built for v in variants}
    word = {True: "complete", False: "no", None: "unknown"}
    out = ["| Arm | " + " | ".join(f"{p.family} pair" for p in contrasts) + " | Complete: method level | Complete: at "
           "the operation |", "|" + "---|" * (len(contrasts) + 3)]
    for arm in _arm_order(arms):
        res = {lv: [pair_outcome(p, _verdicts(arms[arm], lv), built) for p in contrasts]
               for lv in ("method", "operation")}
        cells = [f"{word[m]} / {word[o]}" for m, o in zip(res["method"], res["operation"])]
        out.append(f"| {arm} | " + " | ".join(cells) + " | " + " | ".join(
            _rate(sum(o is True for o in res[lv]), len(contrasts)) for lv in ("method", "operation")) + " |")
    return out


def _matrix(arms: Mapping[str, Mapping], variants: Sequence[Variant]) -> list[str]:
    order = _arm_order(arms)
    out = ["| Case | Variant | label_cve | label_strict | Operation line | " + " | ".join(order) + " |",
           "|" + "---|" * (5 + len(order))]
    rows = [("reference-vulnerable", "reference, vulnerable", "", ""), ("reference-fixed", "reference, fixed", "", "")]
    rows += [(v.case_id, f"{v.family} on {v.base}" + ("" if view_label(v, "label_cve") else f" ({v.status})"),
              v.label_cve, v.label_strict) for v in sorted(variants, key=lambda v: (v.base, v.family))]
    for cid, kind, lc, ls in rows:
        recs = [arms[a].get(cid) for a in order]
        if not any(recs):
            continue
        lines = next((r.get("operation_lines") for r in recs if r and r.get("operation_lines")), None)
        cells = [f"{_symbol(r.get('method'))}{_symbol(r.get('operation'))}" if r else "" for r in recs]
        out.append(f"| {cid} | {kind} | {lc} | {ls} | {lines[0] if lines else '–'} | " + " | ".join(cells) + " |")
    return out


def _differences(arms: Mapping[str, Mapping], variants: Sequence[Variant]) -> list[str]:
    kinds = {v.case_id: v for v in variants}
    rows = []
    for arm in _arm_order(arms):
        for cid, r in sorted(arms[arm].items()):
            if None not in (r.get("method"), r.get("operation")) and r["operation"] != r["method"]:
                v = kinds.get(cid)
                rows.append(f"| {arm} | {cid} | {f'{v.family} on {v.base}' if v else 'reference'} | "
                            f"{v.label_cve if v else ''} | {_symbol(r.get('method'))} | "
                            f"{_symbol(r.get('operation'))} | {r.get('alerts_at_operation', '–')} |")
    if not rows:
        return ["None: every case with both verdicts known has the same verdict at the method level and at the "
                "operation."]
    return ["| Arm | Case | Variant | label_cve | Method level | At the operation | Alerts at the operation |",
            "|---|---|---|---|---|---|---|"] + rows


def _count(c: tuple[int, int]) -> str:
    """(complete, unknown) pairs as "2" or "2+1?"."""
    return f"{c[0]}+{c[1]}?" if c[1] else str(c[0])


def _success_table(decision: Mapping) -> list[str]:
    out = ["| Draw | Status | Item 1: more complete pairs than built-in / simple memory / scratch | Item 2: transferred "
           "repair in this draw | Item 3: no unsafe variant silenced (method level; at the operation) | Draw "
           "succeeds | Prerequisites: learned corrects / regresses vs no conditions | End to end vs Stage 5 memory / "
           "matched compute |", "|---|---|---|---|---|---|---|---|"]
    for d, r in decision["draws"].items():
        status = (r["status"] or ("no record" if "item1" in r else "not run")) + (
            f" ({'a failure' if r['failure'] == 'no_query' else 'a non-win'})" if r["failure"] else "")
        ran = r.get("end_to_end_ran") or dict.fromkeys(r["end_to_end"], False)
        excluded = r.get("end_to_end_excluded") or dict.fromkeys(r["end_to_end"], False)
        e2e = " / ".join("excluded (rejected diagnostic)" if excluded[c] else _yes(v) if ran[c] else "not run"
                         for c, v in r["end_to_end"].items()) + {
            True: "; may count", False: "; may not count (a non-win)", None: "; counts undecided"}[r["end_to_end_counts"]]
        if "item1" not in r or decision["unavailable"]:
            out.append(f"| {d} | {status} | – | – | – | {_yes(r['success'])} | – | {e2e} |")
            continue
        i1 = " / ".join(f"{_yes(x['beats'])} ({_count(x['learned'])} vs {_count(x['other'])})" if x["ran"] else
                        "undecided (not run)" for x in r["item1"].values())
        i2 = _yes(r["items"][2]) + "".join(f"; {p.family} pair {p.pair_id}" for p in r["repairs"])
        if r["possible_repairs"] and r["items"][2] is None:
            i2 += "; possible: " + ", ".join(f"{p.family} pair {p.pair_id}" for p in r["possible_repairs"])
        i3 = _yes(r["items"][3]) + "".join(
            f"; silenced at the {'method level' if lv == 'method' else 'operation'}: {', '.join(r['silenced'][lv])}"
            for lv in HARM_LEVELS if r["silenced"][lv])
        if r["items"][3] is None:
            i3 += "".join(f"; unevaluated at the {'method level' if lv == 'method' else 'operation'}: "
                          f"{', '.join(r['unsure_silenced'][lv])}" for lv in HARM_LEVELS if r["unsure_silenced"][lv])
        pre = r["prerequisites"]
        credit = (f"{_yes(pre['credit'])}; corrects: {', '.join(pre['corrects']) or 'none'}; regresses: "
                  f"{', '.join(pre['regresses']) or 'none'}")
        out.append(f"| {d} | {status} | {i1} | {i2} | {i3} | {_yes(r['success'])} | {credit} | {e2e} |")
    word = {True: "met", False: "not met", None: "undecided"}
    rejected = [f"{c} in draw {d}" for d, r in decision["draws"].items() for c in r.get("rejected_controls") or []]
    if decision.get("item3_undecided"):
        out += ["", "Item 3 is undecided for " + "; ".join(f"{f} ({why})" for f, why in
                                                          decision["item3_undecided"].items())
                + ": an operator rejected the label builder's drop of that family, so its variants were not scored."]
    out += ["", "Item 1 counts complete pairs, learned vs the comparator; n+k? adds k pairs that a missing verdict "
                "leaves unknown. Item 2 names each draw's repaired pairs (anchor/twin); draws are never pooled. A "
                "comparison with an arm that did not run is undecided under every status. A draw without a record "
                "has its items computed and its success undecided; \"no_query\" draws are failures, \"fallback\" and "
                "\"integration_failure\" draws non-wins, and only \"scored\" draws may count end to end "
                "(`lwt.stage6_records`). An arm whose recorded `arm_status` is not accepted, built, fallback or "
                "rejected_diagnostic did not run; a rejected diagnostic is scored like any query but takes part in no "
                "end-to-end comparison, which stays undecided.",
            "", f"Success rule on {decision['target']} (pairs and repairs {LEVELS[decision['level']]}; item 3 at both "
                f"levels), over draws {' and '.join(map(str, DRAWS))}: **{word[decision['success']]}**; end to end: "
                f"**{word[decision['end_to_end']]}**" + (
                    f" (a control's synthesis was rejected: {', '.join(rejected)}; no end-to-end claim either way, §5)"
                    if rejected and decision["end_to_end"] is None else "") + "."]
    return out


HOW_TO_READ = (
    "How to read it. *Method level*: QLCoder's rule (an alert touching the patched method; `lwt.protocol_a`), the "
    "primary verdict. *At the operation*: an alert whose endpoint (its primary location, or the last step of a code "
    "flow) is on the line of the write the CVE's own attack reaches, resolved in each variant's own source; a "
    "secondary view, and with the method level the second test of item 3. Views: `label_cve` on all scored cases "
    "(primary), `label_strict` on all scored cases, and `agreed` (`label_cve` where the two labels agree). Identical "
    "programs count once. Recall: alerts on unsafe cases over all unsafe cases (an error counts as a miss); false "
    "alarms: alerts on safe cases over the safe cases that ran (an error is listed, never counted as quiet). A pair (on "
    "the fixed base: T00 with T07F, T08F, T09F; T04 with T04B) is complete when its anchor is quiet and its twin "
    "alerts; a pair contrasts a safe anchor with an unsafe twin, so a view where the anchor is unsafe has no pairs. "
    "Every arm is scored on the same cases, whatever its legacy pair test. Undecided: a comparison that an unevaluated "
    "verdict could change, or with an arm that did not run. An operation verdict counts only where both blind audits "
    "confirm the anchored write (D-070); one they do not confirm is withheld: undecided, outside the recall at the "
    "operation (over the confirmed unsafe cases; \"unavailable\" when none is confirmed) and outside the verdicts "
    "that differ, and listed with its reason.")


def render(targets: Sequence[Target], *, title: str = "", intro: str = "", rule: str = "named_edit",
           command: str = "", brief: bool = False, level: str = "method") -> str:
    """The markdown report of TARGETS. LEVEL is the primary verdict level (`LEVELS`), for pair counts and repairs;
    the success rule is decided at it and shown at the other level for comparison. RULE is the twin rule pairs are
    counted under (`pairs_from`). Without TITLE there is no header (a section to append); BRIEF leaves out the
    per-case verdicts and the list of differences."""
    other = "operation" if level != "operation" else "method"
    out = []
    if title:
        out += [f"# {title}", ""]
        if command:
            out += [f"Generated by `{command}` on {datetime.now().astimezone().strftime('%Y-%m-%d %H:%M %Z')} "
                    "(`src/lwt/stage6_scoring.py`; docs/STAGE6_PROTOCOL.md §5).", ""]
        if intro:
            out += [intro, ""]
        out += [HOW_TO_READ + f" Primary level: {LEVELS[level]}. Pairs are counted under the "
                f"{'named-edit' if rule == 'named_edit' else 'location'} twin rule.", "",
                "## Summary (`label_cve`)", "", *summary_table(targets, rule), ""]
    for t in targets:
        if t.unavailable:
            out += [f"## {t.name}", "", f"Unavailable: {t.unavailable}. Its scheduled draws are decided from their "
                    "records alone.", "", "### Success rule (§5)", "",
                    *_success_table(decisions(t, [], level=level)), ""]
            continue
        pairs = pairs_from(t.checks, rule)
        op = t.operation()
        counts = {v: scored(t.variants, v) for v in VIEWS}
        statuses = Counter((v.status, view_label(v, "label_cve") is not None) for v in t.variants)
        out += [f"## {t.name}", "",
                f"Scored variants: {len(counts['label_cve'])} programs"
                + "".join(f"; {v}: {sum(x == 'unsafe' for x in c.values())} unsafe, "
                          f"{sum(x == 'safe' for x in c.values())} safe" for v, c in counts.items())
                + ". Label statuses: " + ", ".join(f"{s or 'none'} {n} ({'scored' if ok else 'not scored'})"
                                                   for (s, ok), n in sorted(statuses.items()))
                + f". Unbuilt: {', '.join(v.case_id for v in t.variants if not v.built) or 'none'}. Identical "
                f"programs: {'; '.join(', '.join(g) for g in identical_programs(t.variants)) or 'none'}. Labels made "
                f"for another program (not scored): {sum(v.bound is False for v in t.variants)}; labels that record no "
                f"program: {sum(v.bound is None for v in t.variants)}. Predictions from another database (dropped): "
                f"{t.stale}.", "",
                f"Operation (the secondary view): `{op.anchor}` in `{op.file}::{op.method}`." if op else
                "Operation: not declared (no verdict at the operation).", "",
                "Unverified variants (left out of the primary view, reported in the per-case verdicts): "
                + (", ".join(f"{v.case_id} ({v.family} on {v.base})" for v in t.variants if v.compile == "unverified")
                   or "none") + ".", "",
                "### Pairs", "", *checks_table(t.checks, pairs, t.variants)]
        for d, draw in sorted(t.draws.items()):
            out += ["", f"### Draw {d}", ""]
            if draw["status"]:
                out += [f"Record: status {draw['status']}" + (f"; {draw['record']['note']}" if draw["record"].get("note")
                                                              else "") + ".", ""]
                if statuses := draw["record"].get("arm_status"):
                    out += ["Arm statuses (`arm_status`): "
                            + ", ".join(f"{a} {statuses[a]}" for a in _arm_order(statuses)) + ".", ""]
            if ladders := draw.get("ladders"):
                out += ["Ladders (D-085, selected on the target side by QLCoder's own pair test): "
                        + "; ".join(f"{name} selects {sel['selected'] or 'nothing'} ({sel['why']})"
                                    for name, sel in ladders.items()) + ".", ""]
            arms = draw["arms"]
            if not arms:
                continue
            out += [f"Primary, {LEVELS[level]}" + (" (the legacy pair test is on the reference pair)"
                                                   if level == "method" else "") + ":", "",
                    *_score_table(arms, t.variants, pairs, level, t.unconfirmed), "",
                    f"Secondary, {LEVELS[other]}:", "", *_score_table(arms, t.variants, pairs, other, t.unconfirmed),
                    "",
                    "Pairs (`label_cve`), method level / at the operation:", "", *_pair_table(arms, t.variants, pairs)]
            if withheld := _withheld_list(t.unconfirmed):
                out += ["", "Operation verdicts withheld by the audit gate (D-070; undecided: outside the recall at "
                        "the operation and the verdicts that differ), by reason:", "", *withheld]
            if left_out_pairs(pairs, t.variants):
                out += ["", "Pairs left out of the primary view (secondary view; why: "
                        + "; ".join(f"{k}: {v}" for k, v in left_out_pairs(pairs, t.variants).items()) + "):", "",
                        *_pair_table(arms, t.variants, pairs, primary=False)]
            if not brief:
                out += ["", "Verdicts per case (first symbol at the method level, second at the operation; + alert, "
                        "- quiet, ? not evaluated):", "", *_matrix(arms, t.variants), "",
                        "Where the two verdicts differ:", "", *_differences(arms, t.variants)]
        out += ["", f"### Success rule (§5, `label_cve`, {rule.replace('_', '-')} rule)", ""]
        if not any("learned" in draw["arms"] or draw["status"] for draw in t.draws.values()):
            out += ["No draw has a learned arm or a draw record: every item is undecided."]
        else:
            out += [*_success_table(decisions(t, pairs, level=level)), "",
                    f"For comparison only, pairs and repairs {LEVELS[other]}:", "",
                    *_success_table(decisions(t, pairs, level=other))]
        out.append("")
    return "\n".join(out).rstrip("\n") + "\n"


# -- command line --------------------------------------------------------------------------------------------

def predict_records(runner, paths, cve: str, arms: Mapping[str, Path], *, draw: int = 1, target: str | None = None,
                    op: Operation | None = None, workers: int = 4) -> list[dict]:
    """Every arm's query (ARMS: name -> frozen query) on CVE's reference pair and labelled variants, one record each,
    through RUNNER (which holds the machine-wide CodeQL slots), under CVE's lock (D-047, lwt.process.cve_lock): held
    from reading its cases to its last analysis and released on return, so a caller evaluating several CVEs holds one
    at a time. OP defaults to the spec's operation."""
    from concurrent.futures import ThreadPoolExecutor

    from lwt.process import cve_lock
    from lwt.refine_run import reference_cases
    with cve_lock(cve, paths.data):
        spec = None if op else spec_for(cve, paths.private_evaluation)
        op, call = (op, None) if op else (spec.operation, spec.operation_call)
        cases = [*reference_cases(paths, cve), *variant_cases(paths, cve)]
        jobs = [(arm, Path(q), c) for arm, q in arms.items() for c in cases]
        with ThreadPoolExecutor(workers) as pool:
            rows = list(pool.map(lambda j: predict_row(runner, j[1], j[2], op, call), jobs))
    return [{"target": target or cve, "cve": cve, "draw": draw, "arm": arm, "case": case.case_id, "query": str(query),
             "operation_anchor": list(op) if op else None, **row} for (arm, query, case), row in zip(jobs, rows)]


# -- scoring a bundle again (review S6-005, rounds 1 and 2) -------------------------------------------------------

def label_problems(paths, cve: str, final: Mapping) -> list[str]:
    """Why CVE's reviewed label files in this evaluator registry (PATHS.private_evaluation) are not the ones a bundle
    was scored with: one is missing, or is not the one the bundle's final label record FINAL bound (its `sets`'
    `labels_sha256`, None for no file; review S6-004). A record from before the digests names the sets whose files
    must exist; one that names none of the CVE's sets requires its challenges' file."""
    from lwt.provenance import file_sha256
    out = []
    sets = {s: v for s, v in (final.get("sets") or {}).items() if s in (cve, f"{cve}.twins")} or {cve: {}}
    for s, v in sets.items():
        path = paths.private_evaluation / f"{s}.labels.csv"
        digest = file_sha256(path) if path.is_file() else None
        if "labels_sha256" in v and v["labels_sha256"] != digest:
            out.append(f"{path.name} is not the reviewed label file the final label record bound")
        elif "labels_sha256" not in v and digest is None:
            out.append(f"no reviewed label file {path.name}")
    return out


def _few(cases: Iterable[str], n: int = 5) -> str:
    cases = sorted(cases)
    return ", ".join(cases[:n]) + (f" and {len(cases) - n} more" if len(cases) > n else "")


def rescore_problems(paths, targets: Sequence[Target], records: Sequence[Mapping], predict: Mapping,
                     final: Mapping) -> list[str]:
    """Why the draws a bundle's predict.json (PREDICT) lists as evaluated cannot be scored here as they were scored
    (review S6-005): TARGETS, as `load_targets` loaded them from RECORDS (the bundle's draw records and predictions),
    must give each such draw the cohort its predictions cover. Predict covered every labelled case of the case
    manifests, whatever its label status, so pending rows are in both and the label builder's dropped families in
    neither. Each problem is one of:
    - the target loads as unavailable (no spec in this evaluator registry, or its records under preparation);
    - a reviewed label file is missing or is not the one the final label record FINAL bound (`label_problems`);
    - a case's source tree is gone, though predict read it (its predictions record no source error);
    - the bundle holds no prediction for the draw;
    - predictions are dropped because their case's database is gone or changed (its metadata missing, another data
      root: `group_records`' stale ones);
    - a predicted case no longer loads as a labelled case, or a labelled case of the manifests has no prediction from
      one of the draw's arms."""
    by_name = {t.name: t for t in targets}
    evaluated: dict[str, list[int]] = {}
    for item in predict.get("evaluated") or []:
        name, _, draw = item.rpartition(" draw ")
        evaluated.setdefault(name, []).append(int(draw))
    out = []
    for name, draws in evaluated.items():
        t = by_name.get(name)
        what = f"{t.cve if t else name} ({', '.join(f'{name} draw {d}' for d in draws)})"
        if t is None or t.unavailable:
            out.append(f"{what}: " + (f"it loads as unavailable ({t.unavailable})" if t else "not in the records"))
            continue
        out += [f"{what}: {p}" for p in label_problems(paths, t.cve, final)]
        rows = [r for r in records if not is_draw_record(r) and (r.get("target") or r["cve"]) == name]
        covered = {v.case_id: v for v in t.variants if v.source}               # the labelled cases predict covered
        if gone := {c for c, v in covered.items() if not v.source.is_dir()} - {r["case"] for r in rows
                                                                               if r.get("source_error")}:
            out.append(f"{what}: the source trees of {len(gone)} case(s) are gone ({_few(gone)})")
        for d in draws:
            draw = t.draws.get(d) or {}
            held = {(r["arm"], r["case"]) for r in rows if int(r["draw"]) == d
                    and (draw.get("record") is None or declared(draw["record"], r))}
            kept = {(a, c) for a, recs in (draw.get("arms") or {}).items() for c in recs}
            if not held:
                out.append(f"{name} draw {d}: the bundle holds no prediction for it")
                continue
            if dropped := {c for _, c in held - kept}:
                out.append(f"{name} draw {d}: the predictions of {len(dropped)} case(s) come from a database that is "
                           f"gone or changed ({_few(dropped)})")
            if unlabelled := {c for _, c in held if not c.startswith("reference-")} - {v.case_id for v in t.variants}:
                out.append(f"{name} draw {d}: {len(unlabelled)} predicted case(s) no longer load as labelled cases "
                           f"({_few(unlabelled)})")
            for arm in sorted({a for a, _ in held}):
                if unpredicted := set(covered) - {c for a, c in held if a == arm}:
                    out.append(f"{name} draw {d}: {arm} has no prediction for {len(unpredicted)} labelled case(s) "
                               f"({_few(unpredicted)})")
    return out


def require_rescore(paths, targets: Sequence[Target], records: Sequence[Mapping], predict: Mapping,
                    final: Mapping) -> None:
    """Refuse, before anything is written, to score a bundle's evaluated draws again where they cannot be scored as
    they were (`rescore_problems`; the arguments as there): without the bundle's own inputs, a target would be decided
    unavailable, or on another cohort, over its recorded result (review S6-005)."""
    if problems := rescore_problems(paths, targets, records, predict, final):
        raise SystemExit("predict.json lists draws as evaluated that cannot be scored here as they were scored: "
                         + "; ".join(problems) + ". Scoring a bundle again needs the bundle, the evaluator registry "
                         f"that scored it ({paths.private_evaluation}) and the data root's challenge records "
                         f"({paths.data}: case manifests and source trees, database metadata, no preparation marker) "
                         "as they were (docs/STAGE6_RUNBOOK.md §8; REPRODUCE.md step 2). "
                         "Nothing was written.")


# -- standard CodeQL's CWE-22 queries on the scored cases (D-075's extension: the course report's baseline) ------

STANDARD_QUERIES = ("TaintedPath.ql", "ZipSlip.ql")        # scripts/condition_s.py's, shipped with CodeQL 2.22.2
STANDARD_PACK = "qlpacks/codeql/java-queries/1.6.1/Security/CWE/CWE-022"
STANDARD = "standard"                                       # the baseline's name in the tables, as an arm's
STANDARD_DRAW = 0                                           # its records belong to no draw


def combine_standard(rows: Mapping[str, Mapping]) -> dict:
    """The standard queries' rows on one case (query file name -> `predict_row`), combined as scripts/condition_s.py
    combines them: their alerts together, so each verdict is an alert from either query. An error in either leaves
    every verdict None, with the error, never a verdict; an operation verdict that either query could not take
    (`operation_error`) is None as well."""
    rows = dict(rows)
    first = next(iter(rows.values()))
    out = {"db_key": first.get("db_key"),
           "per_query": {q: {k: r.get(k) for k in ("method", "method_with_sink", "operation", "error_kind",
                                                   "result_key")} for q, r in rows.items()}}
    errors = {q: r.get("error_kind") or "unevaluated" for q, r in rows.items()
              if r.get("error_kind") or r.get("method") is None}
    if errors:
        return {**out, "method": None, "method_with_sink": None, "operation": None,
                "error_kind": next(iter(errors.values())), "errors": errors}
    operations = [r.get("operation") for r in rows.values()]
    return {**out, "method": any(r["method"] for r in rows.values()),
            "method_with_sink": any(bool(r.get("method_with_sink")) for r in rows.values()),
            "operation": None if None in operations else any(operations), "error_kind": None,
            "operation_lines": first.get("operation_lines"),
            **{k: r[k] for r in rows.values() for k in ("operation_error",) if r.get(k)}}


def standard_records(runner, paths, target: str, cve: str, predicted: Mapping[str, Collection], *,
                     workers: int = 4) -> list[dict]:
    """The standard queries on the cases `predict` scored for TARGET (PREDICTED: case -> the keys of the databases
    its predictions came from), through RUNNER, under CVE's lock (D-047) as `predict_records` holds it: one record per
    case, shaped as a prediction of the arm STANDARD in STANDARD_DRAW. A case is evaluated only on the very database
    predict used. One whose database changed since, that predict saw on more than one database, or that is no longer
    a case, is an error with the reason, never evaluated on another database."""
    from concurrent.futures import ThreadPoolExecutor

    from lwt.process import cve_lock
    from lwt.refine_run import reference_cases
    queries = runner.codeql_home / STANDARD_PACK
    with cve_lock(cve, paths.data):
        spec = spec_for(cve, paths.private_evaluation)
        op, call = spec.operation, spec.operation_call
        cases = {c.case_id: c for c in [*reference_cases(paths, cve), *variant_cases(paths, cve)]}
        why = {}
        for cid, keys in predicted.items():
            if cid not in cases:
                why[cid] = "no longer a case"
            elif len(set(keys)) > 1:
                why[cid] = f"predict scored it on {len(set(keys))} databases"
            elif next(iter(keys)) != getattr(cases[cid].db, "key", None):
                why[cid] = "its database changed since predict"
        jobs = [(cid, q) for cid in sorted(predicted) if cid not in why for q in STANDARD_QUERIES]
        with ThreadPoolExecutor(workers) as pool:
            rows = list(pool.map(lambda j: predict_row(runner, queries / j[1], cases[j[0]], op, call), jobs))
    by_case: dict[str, dict[str, Mapping]] = {}
    for (cid, q), row in zip(jobs, rows):
        by_case.setdefault(cid, {})[q] = row
    base = {"target": target, "cve": cve, "draw": STANDARD_DRAW, "arm": STANDARD, "query": " + ".join(STANDARD_QUERIES),
            "operation_anchor": list(op) if op else None}
    return [*({**base, "case": cid, **combine_standard(by_case[cid])} for cid in sorted(by_case)),
            *({**base, "case": cid, "method": None, "method_with_sink": None, "operation": None, "db_key": None,
               "error_kind": "not_evaluated", "error": w} for cid, w in sorted(why.items()))]


def standard(paths, bundle: Path, out: Path, runner, *, statuses: Sequence[str] = ("accepted",),
             rule: str = "named_edit", workers: int = 4) -> tuple[dict, str]:
    """Standard CodeQL's CWE-22 queries (STANDARD_QUERIES, shipped and fixed: nothing is tuned) on exactly the cases
    BUNDLE's predict scored for each scheduled target, on the databases it scored them on (`standard_records`), and
    scored with the arms' rules: the method level and the operation (only where both blind audits confirm the
    anchor, `gate_operation`), under every view, with the same one-edit pairs and the legacy pair test. A target the
    bundle left out (predict.json) is unavailable with its reason, and so is one predict scored no case of. Each draw
    predict.json lists as evaluated must load here with the cohort its predictions cover, or nothing runs
    (`require_rescore`, on the bundle's own draw records and predictions; review S6-005). Returns standard.json's body
    and the markdown table, for folder OUT, which lies beside the bundle, never inside it: nothing is written into the
    bundle, whose files the pre-scoring record pins."""
    from lwt.config import REPO_ROOT
    from lwt.provenance import code_state, file_sha256
    from lwt.stage6_records import read_schedule
    if out.resolve() == bundle.resolve() or out.resolve().is_relative_to(bundle.resolve()):
        raise SystemExit(f"{out} lies in the bundle {bundle}: its files are pinned, so the standard queries' outputs "
                         "go beside it")
    if not (bundle / "predictions.jsonl").is_file():
        raise SystemExit(f"{bundle} holds no predictions.jsonl: the standard queries run on the cases predict scored")
    queries = runner.codeql_home / STANDARD_PACK
    if missing := [q for q in STANDARD_QUERIES if not (queries / q).is_file()]:
        raise SystemExit(f"the shipped queries {missing} are not in {queries}")
    schedule = read_schedule(bundle / "targets.json")
    predict = json.loads((bundle / "predict.json").read_text()) if (bundle / "predict.json").is_file() else {}
    left_out = predict.get("unavailable") or {}
    final = next((p for p in (bundle / "labels_final.json", paths.data / "data" / "stage6" / "labels" / "final.json")
                  if p.is_file()), None)                                  # as the report reads it
    predictions, cohort = _jsonl(bundle / "predictions.jsonl"), {}   # read once; the cohort loaded once (S6-017)
    if predict.get("evaluated"):                  # the scored cohort as it was, before any query runs (S6-005)
        scored = [*(_jsonl(bundle / "draws.jsonl") if (bundle / "draws.jsonl").is_file() else []), *predictions]
        require_rescore(paths, load_targets(paths, scored, statuses, schedule, left_out, cohort=cohort), scored,
                        predict, json.loads(final.read_text()) if final else {})
    scored_cases: dict[tuple[str, str], dict[str, set]] = {}
    for r in predictions:
        if not is_draw_record(r):
            scored_cases.setdefault((r.get("target") or r["cve"], r["cve"]), {}).setdefault(r["case"], set()).add(
                r.get("db_key"))
    records = [r for e in schedule if e["cve"] not in left_out and (e["target"], e["cve"]) in scored_cases
               for r in standard_records(runner, paths, e["target"], e["cve"], scored_cases[e["target"], e["cve"]],
                                         workers=workers)]
    results, lines = [], []
    for t in load_targets(paths, records, statuses, schedule, left_out, cohort=cohort):
        if t.unavailable or (t.name, t.cve) not in scored_cases:
            why = t.unavailable or "predict scored no case of it"
            results.append({"target": t.name, "cve": t.cve, "unavailable": why})
            lines.append(f"| {t.name} | – | unavailable: {_cell(why)} ||||||")
            continue
        pairs = pairs_from(t.checks, rule)
        recs = (t.draws.get(STANDARD_DRAW) or {}).get("arms", {}).get(STANDARD, {})
        scores = {level: {view: arm_scores(_verdicts(recs, level), t.variants, pairs, view,
                                           _withheld(t.unconfirmed, level)) for view in VIEWS}
                  for level in ("method", "operation")}
        results.append({"target": t.name, "cve": t.cve, "unavailable": None, "legacy_pair_test": _legacy(recs),
                        "pairs": {view: [p.pair_id for p in view_pairs(pairs, t.variants, view)] for view in VIEWS},
                        "scores": scores, "withheld": dict(t.unconfirmed), "stale": t.stale,
                        "errors": {c: r.get("error") or r.get("error_kind") for c, r in recs.items()
                                   if r.get("method") is None},
                        "cases": recs})
        for level, by_view in scores.items():
            cells = [_yes(_legacy(recs)) if level == "method" else "–"]
            for s in by_view.values():
                unknown = f" ({s['unknown_pairs']} unknown)" if s["unknown_pairs"] else ""
                cells.append(f"{_recall(s)} / {_rate(s['alerts_safe'], s['alerts_safe'] + s['quiet_safe'])} / "
                             f"{_rate(s['complete'], s['pairs'])}{unknown}")
            withheld = sum(c in _withheld(t.unconfirmed, level) for c in recs) if level == "operation" else "–"
            lines.append(f"| {t.name} | {LEVELS[level]} | " + " | ".join(cells)
                         + f" | {max(s['errors'] for s in by_view.values())} | {withheld} |")
    inputs = {n: file_sha256(bundle / n) for n in ("targets.json", "predictions.jsonl", "predict.json")
              if (bundle / n).is_file()}
    body = {"kind": "standard CodeQL CWE-22 queries on the Stage 6 cases (D-075's extension)",
            "at": datetime.now().astimezone().isoformat(timespec="seconds"), "bundle": str(bundle), "inputs": inputs,
            "queries": {q: {"path": str(queries / q), "sha256": file_sha256(queries / q)} for q in STANDARD_QUERIES},
            "codeql": {"version": runner.ident.version, "sha": runner.ident.sha},
            "combined": "an alert from either query; an error in either is the case's error (scripts/condition_s.py)",
            "statuses": list(statuses), "twin_rule": rule, "levels": ["method", "operation"], "views": list(VIEWS),
            "targets": results, "code": code_state(REPO_ROOT)}
    text = "\n".join([
        "# Standard CodeQL CWE-22 queries on the Stage 6 cases", "",
        f"Generated by `python -m lwt.stage6_scoring standard --bundle {bundle} --out {out}` at {body['at']}. CodeQL's "
        f"shipped {' and '.join(STANDARD_QUERIES)} (java-queries 1.6.1, CodeQL {runner.ident.version}), their alerts "
        "combined as scripts/condition_s.py combines them, ran on the case databases the bundle's predictions came "
        "from. They are scored with the arms' rules: the method level, and the operation only where both blind audits "
        "confirm the anchor, under each label view, with the same one-edit pairs. An error is never a verdict, and "
        "nothing was tuned.", "",
        "| Target | Level | Legacy pair test | " + " | ".join(f"{v}: recall / false alarms / complete pairs"
                                                         for v in VIEWS) + " | Errors | Withheld by the audit gate |",
        "|---|---|---|---|---|---|---|---|", *lines, ""])
    return body, text


def _predict(args: argparse.Namespace) -> int:
    from lwt.codeql_runner import CodeQLRunner
    from lwt.config import LwtPaths
    paths = LwtPaths.from_env()
    runner = CodeQLRunner(paths, paths.tools / "codeql-2.22.2" / "codeql", threads=args.threads, ram_mb=args.ram_mb)
    op = Operation(*args.operation.split("::", 2)) if args.operation else None
    records = predict_records(runner, paths, args.cve, dict(a.split("=", 1) for a in args.arm), draw=args.draw,
                              target=args.target, op=op, workers=args.workers)
    with Path(args.out).open("a") as f:
        f.writelines(json.dumps(r) + "\n" for r in records)
    print(json.dumps({"records": len(records), "errors": sum(r["method"] is None for r in records),
                      "unresolved_operation": sum("operation_error" in r for r in records)}))
    return 0


def refuse_overwrite(outputs: Sequence[Path], replace: bool) -> None:
    """Refuse, before anything is computed, to write over an output that exists, unless REPLACE, a deliberate rewrite
    (review S6-005, round 3): a replay never replaces a recorded score. An exact replay writes to new paths and is
    compared with the recorded files; any other result is an alternative analysis, kept beside them."""
    if not replace and (there := [str(p) for p in outputs if p.exists()]):
        raise SystemExit(f"{', '.join(there)} already exist{'s' if len(there) == 1 else ''}: scoring never "
                         "overwrites a recorded output. Write to a new path and compare it with the recorded files "
                         "(REPRODUCE.md step 2's diff), or pass --replace for a deliberate "
                         "rewrite.")


def _standard(args: argparse.Namespace) -> int:
    from lwt.codeql_runner import CodeQLRunner
    from lwt.config import LwtPaths
    refuse_overwrite([args.out / "standard.json", args.out / "standard.md"], args.replace)
    paths = LwtPaths.from_env()
    runner = CodeQLRunner(paths, paths.tools / "codeql-2.22.2" / "codeql", threads=args.threads, ram_mb=args.ram_mb)
    body, text = standard(paths, args.bundle, args.out, runner, statuses=tuple(args.statuses.split(",")),
                          rule=args.twin_rule, workers=args.workers)
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "standard.json").write_text(json.dumps(body, indent=2, default=_json_default) + "\n")
    (args.out / "standard.md").write_text(text)
    print(json.dumps({"targets": len(body["targets"]), "cases": sum(len(r.get("cases") or {}) for r in body["targets"]),
                      "errors": sum(len(r.get("errors") or {}) for r in body["targets"]), "out": str(args.out)}))
    return 0


def report_targets(paths, files: Sequence[Path | str], statuses: Sequence[str] = ("accepted",),
                   schedule: Path | str | None = None) -> list[Target]:
    """The targets `report` decides, loaded from FILES (JSONL files of draw records and predictions) as `report` loads
    them, for `report` and for any other reader of the same scores (`lwt.fresh_criterion`): STATUSES are the label
    statuses scored, SCHEDULE a file of the scheduled targets (`lwt.stage6_records.read_schedule`). A predict.json
    beside the files (the bundle's) names the targets left out, which are decided unavailable; the final label record,
    the bundle's copy else the label chain's own, names the rejected drops; and the draws predict.json lists as
    evaluated are scored again only with the inputs that scored them (`require_rescore`, which exits before anything
    is written; review S6-005)."""
    from lwt.stage6_records import read_schedule
    statuses = tuple(statuses)
    schedule = read_schedule(Path(schedule)) if schedule else None
    predicted = next((q for p in files if (q := Path(p).parent / "predict.json").is_file()), None)
    predict = json.loads(predicted.read_text()) if predicted else {}
    left_out = predict.get("unavailable") or {}
    # lwt.stage6_labels' final record: the bundle's copy (labels_final.json beside the records, written by
    # lwt.stage6_target predict), else the label chain's own (review S6-LB-010, round 4)
    final = next((q for p in files if (q := Path(p).parent / "labels_final.json").is_file()),
                 paths.data / "data" / "stage6" / "labels" / "final.json")
    drops = rejected_drops(final)
    records = [r for p in files for r in _jsonl(Path(p))]
    targets = load_targets(paths, records, statuses, schedule, left_out, drops)
    require_rescore(paths, targets, records, predict, json.loads(final.read_text()) if final.is_file() else {})  # S6-005
    return targets


def _report(args: argparse.Namespace) -> int:
    from lwt.config import LwtPaths
    refuse_overwrite([Path(args.out), *([Path(args.decisions)] if args.decisions else [])], args.replace)
    targets = report_targets(LwtPaths.from_env(), args.records, args.statuses.split(","), args.schedule)
    intro = Path(args.intro).read_text().strip() if args.intro else ""
    text = render(targets, title=args.title, intro=intro, rule=args.twin_rule, brief=args.brief, level=args.level,
                  command="python -m lwt.stage6_scoring " + " ".join(sys.argv[1:]))
    Path(args.out).write_text(text)
    if args.decisions:
        made = [decisions(t, pairs_from(t.checks, args.twin_rule), level=args.level) for t in targets]
        Path(args.decisions).write_text(json.dumps(made, indent=2, default=_json_default) + "\n")
    print(args.out)
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="command", required=True)
    p = sub.add_parser("predict", help="run arms' queries on a CVE's reference pair and labelled variants")
    p.add_argument("--cve", required=True)
    p.add_argument("--draw", type=int, default=1)
    p.add_argument("--target", help="the target's name in the report (default: the CVE)")
    p.add_argument("--arm", action="append", required=True, help="NAME=QUERY (repeatable)")
    p.add_argument("--operation", help="FILE::METHOD::ANCHOR, instead of the spec's")
    p.add_argument("--out", required=True, help="JSONL file the records are appended to")
    p.add_argument("--workers", type=int, default=4)
    p.add_argument("--threads", type=int, default=4)
    p.add_argument("--ram-mb", type=int, default=8192)
    p.set_defaults(func=_predict)
    r = sub.add_parser("report", help="write the markdown report from draw and prediction records")
    r.add_argument("records", nargs="+", help="JSONL files of draw records (lwt.stage6_records) and predictions; a "
                   "predict.json beside them (the bundle's) names the targets left out, which are decided unavailable, "
                   "and the draws evaluated, which only the evaluator registry that scored them can score again")
    r.add_argument("--out", required=True)
    r.add_argument("--title", default="Stage 6 scores")
    r.add_argument("--intro", help="a file whose text opens the report")
    r.add_argument("--level", choices=sorted(LEVELS), default="method",
                   help="the primary verdict level, for pair counts and repairs (item 3 is tested at both levels)")
    r.add_argument("--twin-rule", choices=("named_edit", "location"), default="named_edit")
    r.add_argument("--statuses", default="accepted", help="label statuses scored, comma-separated")
    r.add_argument("--schedule", help="the scheduled targets (lwt.stage6_records): every one is decided, recorded or "
                                      "not; without it, the targets the records name")
    r.add_argument("--brief", action="store_true", help="leave out the per-case verdicts and differences")
    r.add_argument("--decisions", help="also write the success rule's decisions, every target and draw, as JSON")
    r.add_argument("--replace", action="store_true", help="rewrite --out and --decisions if they exist (a deliberate "
                                                          "rewrite; a replay writes to new paths and is compared)")
    r.set_defaults(func=_report)
    s = sub.add_parser("standard", help="standard CodeQL's CWE-22 queries on the cases a bundle's predict scored, "
                                        "scored with the arms' rules")
    s.add_argument("--bundle", type=Path, required=True, help="a Stage 6 bundle with its predictions")
    s.add_argument("--out", type=Path, required=True, help="a folder beside the bundle (never in it): standard.json "
                                                            "and standard.md")
    s.add_argument("--statuses", default="accepted", help="label statuses scored, comma-separated")
    s.add_argument("--twin-rule", choices=("named_edit", "location"), default="named_edit")
    s.add_argument("--workers", type=int, default=4)
    s.add_argument("--threads", type=int, default=4)
    s.add_argument("--ram-mb", type=int, default=8192)
    s.add_argument("--replace", action="store_true", help="rewrite standard.json and standard.md if they exist (a "
                                                          "deliberate rewrite; a replay writes to a new folder)")
    s.set_defaults(func=_standard)
    args = ap.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
