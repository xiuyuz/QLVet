"""D-085's extension of CodeQL's built-in rule (lwt.protection.extension_library) and its packs for recorded draws
(lwt.stage6_target.extension_packs, extended): the slot library's text offline, and with CodeQL (marker codeql) its
scope on the EXT-SCOPE fixture (the review rounds' cases among them), its private modules on a host with its own
(V2-009), the scope's own conditions under a permissive entry, the reviewer's round-2 to round-5 programs under an
archived development host, and the restriction (V2-013: the scoped slot is never quiet where the union alerts) on every
development variant."""

from __future__ import annotations

import json
import re
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from lwt import stage6_target as st
from lwt.components import PREDICATE
from lwt.config import REPO_ROOT, LwtPaths
from lwt.protection import NONE_SLOT, SCOPE, SCOPE_IMPORTS, extension_library, install, slot_library
from lwt.provenance import file_sha256, tree_digest
from lwt.qlfiles import pack_root
from lwt.stage6_records import EXTENSIONS, LADDERS, draw_record

ENTRY = ("import java\nimport semmle.code.java.dataflow.DataFlow\nprivate import semmle.code.java.controlflow.Guards\n\n"
         "private predicate helper(Expr c) { c instanceof MethodCall }\n\n"
         "predicate recognizes(Expr c, Expr v, DataFlow::Node node) { helper(c) and c = v and node.asExpr() = v }\n\n"
         "bindingset[c, v, node]\npredicate prerequisites(Expr c, Expr v, DataFlow::Node node) { any() }\n")
BUILTIN = st.builtin_slot("CWE-022")
FIXTURE = REPO_ROOT / "fixtures" / "java" / "EXT-SCOPE"


def _module(text: str, name: str) -> str:
    """Module NAME's text in a slot library (private or not), through its closing brace at the start of a line."""
    return re.search(rf"^(?:private )?module {name} {{\n.*?^}}\n", text, flags=re.S | re.M).group(0)


def test_the_extension_keeps_both_rules_as_written_and_ors_them_with_the_entrys_prerequisites():
    learned = slot_library(ENTRY)
    scoped, union = extension_library(BUILTIN, learned), extension_library(BUILTIN, learned, scoped=False)
    assert _module(scoped, "E1") == _module(union, "E1") == _module(learned, "E1")      # the entry, unedited
    assert _module(scoped, "Builtin") == "private module Builtin {\n" + BUILTIN.split("\n\n", 1)[1] + "}\n"  # too
    assert union.splitlines()[:4] == ["import java", "import semmle.code.java.dataflow.DataFlow",
                                      "import semmle.code.java.security.PathSanitizer",
                                      "private import semmle.code.java.controlflow.Guards"]
    entry = "exists(Expr c, Expr v | E1::recognizes(c, v, node) and E1::prerequisites(c, v, node)"
    assert union.endswith(f"predicate {PREDICATE}(DataFlow::Node node) {{\n  Builtin::{PREDICATE}(node)\n  or\n"
                          f"  {entry})\n}}\n")
    # the method's slot: the same rules and D-085's scope (its private module and aliased imports), which only
    # removes nodes from the entry's own protection (V2-013): the union's slot with one more conjunct
    scope = " and Scope::inScope(c, v, node)"
    assert scoped.endswith(f"predicate {PREDICATE}(DataFlow::Node node) {{\n  Builtin::{PREDICATE}(node)\n  or\n"
                           f"  {entry}{scope})\n}}\n")
    assert "\n".join(x for x in scoped.split("\n") if x not in SCOPE_IMPORTS).replace(SCOPE + "\n", "").replace(
        scope, "").replace("within the entry's scope (D-085)", "everywhere (the unscoped union)") == union
    assert SCOPE.startswith("/**") and "\nprivate module Scope {\n" in SCOPE
    assert all(x.startswith("private import ") and " as Scope" in x for x in SCOPE_IMPORTS)


def test_the_scope_is_decided_from_the_program_and_never_names_a_case():
    """The scope reads the entry's binding and the program's calls, returns, guards and copies: no variant, family,
    file, CVE or sink. The only names it uses are java.lang.Boolean's constants and `equals` (review V2-008), the JDK's
    conversions of a path to another form of it (a File, a Path or its name; V2-014) or to its parent, the prefix test
    `startsWith` and the calls that resolve a path (V2-017), `equals` again for the equality of the same resolved
    candidate and root (V2-018), the parent getters that equality's operands never take (V2-022), and `resolve`, a
    child named by a constant under a trusted root (V2-027). It only keeps nodes the entry protects (V2-013)."""
    assert not re.search(r"CVE|T0\d|label|\.java\b|getFile\b|getLocation|sinkNode|ExternalFlow", SCOPE)
    assert set(re.findall(r'hasName\("(\w+)"\)', SCOPE)) == {"equals", "TRUE", "FALSE", "startsWith", "normalize",
                                                         "toAbsolutePath", "resolve"}
    assert set(re.findall(r'"(\w+)"', SCOPE[SCOPE.index("predicate inside("):SCOPE.index("predicate within(")])) == {
        "toPath", "getAbsoluteFile", "getCanonicalFile", "getParentFile", "getPath", "getAbsolutePath",
        "getCanonicalPath", "toString", "getParent", "toFile", "toAbsolutePath", "toRealPath", "normalize",
        "Paths", "get", "Path", "of"}                       # the same path in another form, or its parent
    assert set(re.findall(r'"(\w+)"', SCOPE[SCOPE.index("predicate resolves("):SCOPE.index("predicate absolutizes(")])) == {
        "getCanonicalPath", "getCanonicalFile", "toRealPath", "normalize"}   # never getAbsolutePath and its kin
    assert set(re.findall(r'"(\w+)"', SCOPE[SCOPE.index("predicate absolutizes("):SCOPE.index("predicate derivedStep(")])) == {
        "getAbsoluteFile", "getAbsolutePath", "toAbsolutePath"}              # never after a `normalize`
    assert set(re.findall(r'"(\w+)"', SCOPE[SCOPE.index("predicate parentStep("):SCOPE.index("predicate whole(")])) == {
        "getParentFile", "getParent"}                                         # never in an equality's operand
    assert set(re.findall(r'hasQualifiedName\(([^)]*)\)', SCOPE)) == {
        '"java.lang", "Boolean"', '"java.nio.file", "Paths", "get"', '"java.nio.file", "Path", "of"',
        '"java.util", "Objects", "equals"', '"java.lang", "String", "concat"'}
    assert "bindingset[c, v, node]\n  predicate inScope(Expr c, Expr v, DataFlow::Node node)" in SCOPE


ENTRY2 = ENTRY.replace("c instanceof MethodCall", "c instanceof ClassInstanceExpr")    # its helper shares the name
ENTRY3 = ENTRY.replace("c instanceof MethodCall", "c instanceof VarAccess")


def test_candidate_a_ors_every_eligible_entry_each_in_its_own_module_with_its_own_prerequisites_and_scope():
    one, two = slot_library(ENTRY), slot_library(ENTRY2)
    assert extension_library(BUILTIN, [one]) == extension_library(BUILTIN, one)            # one entry: unchanged
    assert extension_library(BUILTIN, [one], scoped=False) == extension_library(BUILTIN, one, scoped=False)
    for scoped in (True, False):
        both = extension_library(BUILTIN, [one, two], scoped=scoped)
        assert _module(both, "E1") == _module(one, "E1")                                 # each entry as written
        assert _module(both, "E2") == _module(two, "E1").replace("module E1 {", "module E2 {", 1)
        imports = [x for x in both.splitlines() if re.match(r"(private )?import ", x)]
        assert len(imports) == len(set(imports)) and set(imports) == {                   # hoisted once
            *BUILTIN.splitlines()[:3], "private import semmle.code.java.controlflow.Guards",
            *(SCOPE_IMPORTS if scoped else ())}
        scope = " and Scope::inScope(c, v, node)" if scoped else ""
        assert both.endswith(f"predicate {PREDICATE}(DataFlow::Node node) {{\n  Builtin::{PREDICATE}(node)\n  or\n" +
                             "\n  or\n".join(f"  exists(Expr c, Expr v | E{i}::recognizes(c, v, node) and "
                                             f"E{i}::prerequisites(c, v, node){scope})" for i in (1, 2)) + "\n}\n")
        assert both.count(SCOPE) == int(scoped)
    with pytest.raises(ValueError, match="learned arm's slot library"):
        extension_library(BUILTIN, [one, slot_library(ENTRY2, conditions=False)])


def test_the_extension_needs_the_learned_arms_slot_and_a_builtin_slot_of_one_predicate():
    with pytest.raises(ValueError, match="learned arm's slot library"):
        extension_library(BUILTIN, slot_library(ENTRY, conditions=False))       # the no-conditions arm's: refused
    with pytest.raises(ValueError, match="learned arm's slot library"):
        extension_library(BUILTIN, NONE_SLOT)
    with pytest.raises(ValueError, match="once"):
        extension_library(BUILTIN + f"predicate other(DataFlow::Node n) {{ {PREDICATE}(n) }}\n", slot_library(ENTRY))


# -- D-085's swaps for a recorded draw ---------------------------------------------------------------------------------

def _recorded_draw(root: Path, learned: str = "built", others=(), rung: bool = True) -> Path:
    """A recorded draw's folder as `stage6_target.arms` leaves it: its factored host and its built-in and learned
    arms, each installed on the host and hashed, in arms.json; and its offer record, whose fit holds the offered entry
    (ENTRY) after OTHERS, (name, code, eligible) each, as the offer listed them, and whose record of the all-entries
    rung says it exists (RUNG) with more than one eligible entry."""
    host_dir = root / "factoring" / "factored"
    host_dir.mkdir(parents=True)
    (host_dir / "query.ql").write_text("import java\nimport ContainmentGuard\nselect 1\n")
    (host_dir / "ContainmentGuard.qll").write_text(NONE_SLOT)
    host = {"query": str(host_dir / "query.ql"), "hash": file_sha256(host_dir / "query.ql"),
            "pack_digest": tree_digest(host_dir)}
    draw, arms = root / "stage6-x" / "CVE-X-d1", {}
    for arm, text in (("builtin", BUILTIN), ("learned", slot_library(ENTRY))):
        q = install(Path(host["query"]), text, draw / "arms" / arm)
        arms[arm] = {"status": "built", "query": str(q), "hash": file_sha256(q), "pack_digest": tree_digest(pack_root(q)),
                     "slot_sha256": file_sha256(q.parent / "ContainmentGuard.qll")}
    if learned != "built":
        arms["learned"] = {"status": learned}
    (draw / "arms.json").write_text(json.dumps({"status": "done", "host": host, "arms": arms}))
    fit, rows = root / "fit", []
    for name, code, eligible in (*others, ("e-offered", ENTRY, True)):
        (fit / "entries" / name).mkdir(parents=True)
        (fit / "entries" / name / "entry.qll").write_text(code)
        rows.append({"entry": f"entries/{name}", "code_sha256": file_sha256(fit / "entries" / name / "entry.qll"),
                     "eligible": eligible})
    members = sorted((r for r in rows if r["eligible"]), key=lambda r: (r["entry"] != "entries/e-offered", r["entry"]))
    ok = rung or len(members) == 1
    (draw / "offer.json").write_text(json.dumps({                     # the rung as `stage6_target.combined` records it
        "fit": {"path": str(fit)}, "entries": rows, "consistency": "kept", "offered": {"entry": "entries/e-offered"},
        "combined": {"members": [{"entry": r["entry"], "code_sha256": r["code_sha256"]} for r in members],
                     "combined": ok, "why": None if ok else "the set's check: suppressed"}}))
    return draw


def test_a_recorded_draws_swaps_differ_from_its_host_in_their_slot_alone(tmp_path):
    """One eligible entry: the method's two scoped rungs are one slot, d860365's (`extension_library` of the offered
    entry), built once and named by both; the union is d860365's too."""
    draw = _recorded_draw(tmp_path)
    got = st.extension_packs(draw, tmp_path / "out", paths=None)
    packs = got["arms"]
    assert set(packs) == set(EXTENSIONS) and {p["status"] for p in packs.values()} == {"built"}
    assert packs["scoped_union_top1"] == packs["scoped_union"] and got["combined"]["combined"] is True
    recorded = json.loads((draw / "arms.json").read_text())
    for arm, scoped in (("scoped_union", True), ("scoped_union_top1", True), ("union", False)):
        q = Path(packs[arm]["query"])
        assert q.read_text() == Path(recorded["host"]["query"]).read_text()           # the host's query, untouched
        assert (q.parent / "ContainmentGuard.qll").read_text() == extension_library(
            BUILTIN, slot_library(ENTRY), scoped=scoped)
        assert packs[arm]["hash"] == file_sha256(q) and packs[arm]["pack_digest"] == tree_digest(pack_root(q))
    assert not list(draw.parent.glob("*/scoped_union")) and sorted(p.name for p in (tmp_path / "out").iterdir()) == [
        "scoped_union", "union"]                                                       # nothing written in the draw


def test_a_recorded_draws_swaps_or_every_entry_its_offer_found_eligible_the_offered_entry_first(tmp_path):
    draw = _recorded_draw(tmp_path / "a", others=(("e-second", ENTRY2, True), ("e-ineligible", ENTRY3, False)))
    packs = st.extension_packs(draw, tmp_path / "out-a", paths=None)["arms"]
    every = [slot_library(ENTRY), slot_library(ENTRY2)]
    for arm, text in (("scoped_union", extension_library(BUILTIN, every)),
                      ("scoped_union_top1", extension_library(BUILTIN, slot_library(ENTRY))),
                      ("union", extension_library(BUILTIN, every, scoped=False))):
        assert (Path(packs[arm]["query"]).parent / "ContainmentGuard.qll").read_text() == text, arm
    skipped = st.extension_packs(_recorded_draw(tmp_path / "s", others=(("e-second", ENTRY2, True),), rung=False),
                                 tmp_path / "out-s", paths=None)["arms"]     # the all-entries rung is skipped
    assert skipped["scoped_union"] == {"status": "not_built",
                                       "why": "the all-entries rung is skipped (the set's check: suppressed)"}
    assert skipped["scoped_union_top1"]["slot_sha256"] == packs["scoped_union_top1"]["slot_sha256"]
    assert skipped["union"]["slot_sha256"] == packs["union"]["slot_sha256"]            # the same membership
    draw = _recorded_draw(tmp_path / "b", others=(("e-second", ENTRY2, True),))
    (tmp_path / "b" / "fit" / "entries" / "e-second" / "entry.qll").write_text(ENTRY3)
    with pytest.raises(SystemExit, match="changed since the offer"):
        st.extension_packs(draw, tmp_path / "out-b", paths=None)


def test_a_recorded_draw_without_an_offer_gets_only_its_rung_and_a_changed_slot_is_refused(tmp_path):
    """Without an offered entry there is no singleton; the all-entries rung's members are built as recorded."""
    got = st.extension_packs(_recorded_draw(tmp_path / "a", learned="fallback"), tmp_path / "out-a", paths=None)
    assert got["arms"]["scoped_union_top1"] == {"status": "not_built", "why": "no entry was offered"}
    assert (Path(got["arms"]["scoped_union"]["query"]).parent / "ContainmentGuard.qll").read_text() == \
        extension_library(BUILTIN, slot_library(ENTRY))
    draw = _recorded_draw(tmp_path / "b")
    (draw / "arms" / "learned" / "ContainmentGuard.qll").write_text(slot_library(ENTRY, conditions=False))
    with pytest.raises(SystemExit, match="learned: .* is not the slot its arm table hashed"):
        st.extension_packs(draw, tmp_path / "out-b", paths=None)


def test_a_recorded_draw_record_names_the_compiled_swaps_and_the_ladders():
    record = {**draw_record("t", "CVE-X", 1, "scored", arms={"original": "/o.ql", "builtin": "/b.ql"}),
              "arm_status": {"original": "accepted", "builtin": "built"}}
    packs = {"scoped_union": {"query": "/s.ql", "compiles": True}, "scoped_union_top1": {"query": "/t.ql",
                                                                                         "compiles": True},
             "union": {"query": "/u.ql", "compiles": False, "compile_error": "rc=2"}}
    ladders = {"v2": {"candidates": list(LADDERS["v2"]), "selected": "scoped_union", "tests": [], "why": "w"},
               "v2_top1": {"candidates": list(LADDERS["v2_top1"]), "selected": "scoped_union_top1", "tests": [],
                           "why": "w"}}
    rec = st.extended(record, {"extensions": packs, "ladders": ladders})          # select_recorded's record
    assert rec["arms"] == {"original": "/o.ql", "builtin": "/b.ql", "scoped_union": "/s.ql",
                           "scoped_union_top1": "/t.ql", "union": None}
    assert rec["arm_status"] == {"original": "accepted", "builtin": "built", "scoped_union": "built",
                                 "scoped_union_top1": "built", "union": "unavailable (does not compile: rc=2)"}
    assert rec["ladders"] == ladders and record["arms"] == {"original": "/o.ql", "builtin": "/b.ql"}
    failed = st.extended({**record, "status": "integration_failure"}, {"extensions": packs, "ladders": ladders})
    assert failed["arms"]["scoped_union"] is None and failed["arm_status"]["scoped_union"] == "not_built"
    assert draw_record(**{k: rec[k] for k in ("target", "cve", "draw", "status", "offer", "arms", "note",
                                               "ladders")})["ladders"] == rec["ladders"]


# -- the scope with CodeQL: EXT-SCOPE, the reviewers' programs, the development variants --------------------------------

def _scope_marks() -> dict[str, tuple[str, str]]:
    """Line -> (its method, "in" or "out"): the fixture's writes and their scope."""
    marks, method = {}, None
    for i, line in enumerate((FIXTURE / "src" / "Scope.java").read_text().splitlines(), 1):
        if m := re.match(r"\s*static \w+ (\w+)\(", line):
            method = m.group(1)
        if m := re.search(r"//\s*scope:\s*(in|out)\b", line):
            marks[str(i)] = (method, m.group(1))
    return marks


def _runner(data_root: Path, codeql_home: Path, tmp: Path | None):
    """A CodeQL runner with explicit threads and RAM: its caches and scratch under TMP, or the data root's (None)."""
    from lwt.codeql_runner import CodeQLRunner
    return CodeQLRunner(LwtPaths(repo=REPO_ROOT, data=data_root), codeql_home, threads=4, ram_mb=8192,
                        cache_root=tmp and tmp / "cache", scratch_root=tmp and tmp / "scratch")


OR2 = "fit2/OR"          # candidate A on fit2's draws where both entries are eligible: its two entries ORed
OR2R = "fit2/OR-reversed"   # the same entries in the other order (the offered entry comes first: both orders occur)
ORS = (OR2, OR2R)


def _frozen_entries(data_root: Path) -> dict[str, str | list[str]]:
    """The two frozen library fits' stored entries, "fit<k>/<source CVE>" -> code, and candidate A's OR of fit2's two
    entries, OR2 -> their codes, in either order (OR2R; the test is skipped without them)."""
    library = data_root / "data" / "stage6" / "library" / "main"
    if not (library / "fit1" / "LIBRARY.json").is_file():
        pytest.skip("no frozen library fits on this machine")
    got = {f"{fit}/{e.source_cve}": e.code.read_text() for fit in ("fit1", "fit2") for e in st.load_fit(library / fit)}
    return {**got, OR2: [got["fit2/CVE-2018-1002200"], got["fit2/CVE-2022-4244"]],
            OR2R: [got["fit2/CVE-2022-4244"], got["fit2/CVE-2018-1002200"]]}


def _slots(entries: dict[str, str | list[str]]) -> dict[str, str]:
    """The built-in rule's slot, and each entry's (or entries', ORed) unscoped and scoped slots ("<entry>@union",
    "<entry>@scoped")."""
    slots = {"builtin": BUILTIN}
    for name, code in entries.items():
        learned = [slot_library(c) for c in ([code] if isinstance(code, str) else code)]
        slots[f"{name}@union"] = extension_library(BUILTIN, learned, scoped=False)
        slots[f"{name}@scoped"] = extension_library(BUILTIN, learned)
    return slots


def _verdicts(runner, db, host: Path, slots: dict[str, str], out: Path, judge, workers: int = 6) -> dict:
    """Each slot of SLOTS installed on the query HOST and run on DB: slot -> JUDGE(its SARIF)."""
    from lwt.refine_run import assemble

    def one(item):
        name, text = item
        pack = out / name.replace("/", "-").replace("@", "_")
        pack.parent.mkdir(parents=True, exist_ok=True)
        pack.with_suffix(".qll").write_text(text)
        return name, judge(runner.analyze(db, assemble(host, pack.with_suffix(".qll"), pack)).sarif_path)
    with ThreadPoolExecutor(workers) as pool:
        return dict(pool.map(one, slots.items()))


def _beyond_the_union(got: dict, entries, keys) -> list:
    """Where an entry's scoped slot is quiet and its union alerts, at a key of KEYS (a write, a method): the scope
    adding protection the union lacks, which it must never do (review V2-013)."""
    return [(e, k) for e in entries for k in keys if got[f"{e}@scoped"][k] is False and got[f"{e}@union"][k] is True]


def _or_differs(got: dict, keys) -> list:
    """Where candidate A's OR of fit2's two entries, in either order (ORS), does not alert exactly where both entries
    alone alert, at a key of KEYS, in either arm: louder would break its monotonicity, quieter would be a repair
    neither entry makes, and a difference between the orders would make the slot depend on the entries' order."""
    return [(o, arm, k) for o in ORS for arm in ("union", "scoped") for k in keys if got[f"{o}@{arm}"][k] is not (
        got[f"fit2/CVE-2018-1002200@{arm}"][k] and got[f"fit2/CVE-2022-4244@{arm}"][k])]


def _fixture_db(runner, src: Path):
    from lwt.codeql_runner import DbSpec
    return runner.create_db(src, DbSpec(source_digest=tree_digest(src, symlinks="record"),
                                        build_recipe={"dependency_network": "none", "runner": "host"}))


@pytest.mark.codeql
def test_the_scoped_entry_keeps_its_protection_only_where_a_boolean_helpers_result_decides_the_checked_value(
        data_root, codeql_home, tmp_path):
    """Each frozen fit's stored entries, and the hand-written rule packaged as an entry (the control), on every marked
    write of EXT-SCOPE, at the write and at the method (an alert touching it), each level asserted on its own (V2-015):
    - the scoped slot is never quiet where the union alerts (V2-013);
    - in scope it gives the union's verdict (built-in OR entry), outside it the built-in rule's: a helper result
      guarding only a log call, a getter over another entry's path, a write on the failing branch, after a conditional
      or definite reassignment (of the value or of its copy), a helper whose check does not decide its result (an
      independent flag, true either way, `verify ? check : true`), a helper that replaces its parameter, an
      overridable check, an ignored result, inline checks, a void helper and a boolean method's own check;
    - must alert in both arms, for every entry: round 1's logging case (the scoped arm), the guarded getter over another
      entry's path (amendment 5) and every twin, the helper's result ignored; the pre-check alias for the frozen entries;
    - the credit, the frozen entries' apart from the control's: in scope, some frozen entry is quiet where the built-in
      rule alerts on every helper form but two, the bare `if (helper(f)) write(f)` and Astra's pre-check alias (a copy
      made before the check, a log call on the passing branch, the write through the copy), where the frozen entries'
      union alerts and their scoped slot with it; only the control is quiet there. The plain guarded write, its
      `final` copy, the parent's `mkdirs` (inline or through a local), the write of the checked file's name (V2-014),
      and a guarded write whose file is read after the join, in `finally` or after a `catch` (V2-016) are quiet for
      every entry. Review V2-005's guarded getter and its name form are quiet where the union is (fit1's entry and
      fit2's CVE-2022-4244 entry): with the prefix bounded by a separator, the write after the join receives their
      earlier value, the destination folder, which no entry name reaches, or the parent of a file checked to lie inside
      it (amendments 5 and 6); without the boundary the getter is the same to the scope, though it accepts the sibling
      witness (V2-019). A helper that tests only the absolute path, which keeps `..`, protects no write (V2-017; fit2's
      CVE-2022-4244 entry's union is quiet there); one that canonicalizes first and then tests the absolute path keeps
      the control's credit; and the helper accepting the destination itself before its bounded test keeps the
      recognizing entries' credit (V2-018)."""
    from lwt import reference_rule as rr
    from lwt.protocol_a import classify, target_spans
    frozen = _frozen_entries(data_root)
    entries = {"hand-written": st.reference_entry(), **frozen}
    runner = _runner(data_root, codeql_home, tmp_path)
    src = FIXTURE / "src"
    marks = _scope_marks()
    methods = {m: [line for line, (x, _) in marks.items() if x == m] for m, _ in marks.values()}
    spans = {m: target_spans(src, [f"Scope.java::Scope.{m}"]) for m in methods}

    def judge(sarif):
        ends = {e for a in rr.sarif_results(sarif) for e in rr.endpoints(a)}
        return {**{line: f"Scope.java:{line}" in ends for line in marks},
                **{m: classify(sarif, spans[m])["positive"] for m in methods}}
    got = _verdicts(runner, _fixture_db(runner, src), FIXTURE / "query" / "probe.ql", _slots(entries),
                    tmp_path / "packs", judge)
    builtin = got["builtin"]
    assert not _beyond_the_union(got, entries, [*marks, *methods])
    assert not _or_differs(got, [*marks, *methods])
    in_scope = {m for m, lines in methods.items() if {marks[line][1] for line in lines} == {"in"}}
    for name in entries:
        scoped, union = got[f"{name}@scoped"], got[f"{name}@union"]
        for line, (_, scope) in marks.items():                                         # at the write
            assert scoped[line] is (union if scope == "in" else builtin)[line], (name, line)
        for m in methods:                                                               # at the method
            assert scoped[m] is (union if m in in_scope else builtin)[m], (name, m)

    def levels(m):                    # the method's writes, then the method
        return (*methods[m], m)

    def credit(names, level):         # methods where an entry of NAMES is quiet and the built-in rule alerts
        keys = {m: [x for x in methods[m] if marks[x][1] == "in"] if level == "write" else [m] for m in methods}
        return {m for m in methods for k in keys[m] for n in names if builtin[k] and not got[f"{n}@scoped"][k]}
    writes_in_scope = {m for m, lines in methods.items() if "in" in {marks[line][1] for line in lines}}
    neither = {"helperGuardsItsBranch", "helperGuardsALogAfterAnEarlierCopy"}
    canonical_absolute = {"helperCanonicalAbsoluteGuards", "helperCanonicalAbsoluteInlineGuards"}
    unrecognized = {"helperEqualOrInsideEitherGuards"}  # no entry recognizes the `||` form: the permissive test
    assert credit(frozen, "write") == writes_in_scope - neither - canonical_absolute - unrecognized
    assert credit(frozen, "method") == in_scope - neither - canonical_absolute - unrecognized  # (helperAfterTheWrite's
    control = {"helperGuards", "helperGuardsItsBranch", "helperGuardsTheParentAndTheWrite",  # first write alerts)
               "helperGuardsTheParentsLocal", "helperGuardsACopy", "helperGuardsALogAfterAnEarlierCopy",
               "helperGuardsTheNamesWrite", "helperGuardsALocalName", "helperAfterTheWrite",
               "helperGuardsAWriteThenItsPathIsLogged", "helperGuardsAWriteLoggedInFinally",
               "helperGuardsAWriteLoggedAfterACatch", *canonical_absolute}
    assert credit(["hand-written"], "write") == control and credit(["hand-written"], "method") == control & in_scope
    for m in ("helperGuards", "helperGuardsACopy", "helperGuardsTheParentAndTheWrite", "helperGuardsTheParentsLocal",
              "helperGuardsTheNamesWrite", "helperGuardsALocalName", "helperGuardsAWriteThenItsPathIsLogged",
              "helperGuardsAWriteLoggedInFinally", "helperGuardsAWriteLoggedAfterACatch"):
        assert builtin[m] and not any(got[f"{n}@scoped"][k] for n in entries for k in levels(m)), m
    for m in ("helperGuardsAGetter", "helperGuardsANameGetter",     # amendments 5 and 6: quiet where the union is
              "helperGuardsAGetterWithoutABoundary", "helperEqualOrInsideGuards"):
        for n in entries:
            for arm in ("union", "scoped"):
                assert {got[f"{n}@{arm}"][k] for k in levels(m)} == {n not in (
                    "fit1/CVE-2018-1002200", "fit2/CVE-2022-4244", *ORS)}, (m, n, arm)
    for m in neither:
        assert all(got[f"{n}@{arm}"][k] for n in frozen for arm in ("union", "scoped") for k in levels(m)), m
    for m in ("helperGuardsOnlyItsLogging", "helperAbsoluteGuards"):    # the scoped arm, every entry
        assert all(got[f"{n}@scoped"][k] for n in entries for k in levels(m)), m
    assert not any(got["fit2/CVE-2022-4244@union"][k] for k in levels("helperAbsoluteGuards"))
    twins = [m for m in methods if m.startswith("helperIgnored")]
    assert len(twins) == 5
    for m in ("helperGuardsAGetterOverAnotherEntry", "helperGuardsAGetterOverTheSameEntry", *twins):
        assert all(got[s][k] for s in got for k in levels(m)), m
    beyond = {marks[line][0] for name in entries for line in marks
              if marks[line][1] == "out" and not got[f"{name}@union"][line] and builtin[line]}
    assert beyond == {"helperGuardsOnlyItsLogging", "helperFailingBranchWrites", "helperGuardsThenMaybeReassigned",
                      "helperGuardsThenReassigned", "helperFlagGuards", "helperTrueEitherWayGuards",   # round 1
                      "helperGuardsACopyThenMaybeReassigned", "optionalCheckGuards", "checkChosenGuards",
                      "overriddenCheckGuards",                                                          # round 2
                      "helperResultIgnored", "inlineAbsolute", "voidHelperAbsolute", "writeIfInside",
                      "helperAbsoluteGuards"}                                                           # round 5


PERMISSIVE = ("import java\nimport semmle.code.java.dataflow.DataFlow\nprivate import semmle.code.java.dataflow.SSA\n\n"
              "/** Every read of a variable passed to a boolean method that makes a prefix test (the scope alone decides). */\n"
              "predicate recognizes(Expr c, Expr v, DataFlow::Node node) {\n"
              "  exists(MethodCall sw, SsaVariable s |\n"
              "    c.(MethodCall).getMethod().getReturnType() instanceof BooleanType and\n"
              "    sw.getMethod().hasName(\"startsWith\") and sw.getEnclosingCallable() = c.(MethodCall).getMethod() and\n"
              "    v = c.(MethodCall).getAnArgument() and v = s.getAUse() and node.asExpr() = s.getAUse()\n"
              "  )\n}\n\nbindingset[c, v, node]\npredicate prerequisites(Expr c, Expr v, DataFlow::Node node) { any() }\n")


@pytest.mark.codeql
def test_the_scope_alone_under_an_entry_that_protects_every_read_of_a_helpers_argument(data_root, codeql_home,
                                                                                        tmp_path):
    """The scope's own conditions on EXT-SCOPE under a permissive entry (PERMISSIVE: every read of a variable passed to
    a boolean method that makes a prefix test), whose union is quiet on every helper form, at the write and at the
    method: the scoped slot keeps the credit where a helper's check decides its passing return on a resolved candidate
    (the direct and early returns, the equality of the same resolved candidate and root before the bounded test, in an
    `if` or with `||` (V2-018), a candidate canonicalized before its absolute path is tested (V2-017's refinement)),
    and leaves alerting a helper testing only the absolute path (V2-017), a flag the check does not decide, true either
    way, `verify ? check : true` (V2-007) and an ignored result."""
    from lwt import reference_rule as rr
    from lwt.protocol_a import classify, target_spans
    runner = _runner(data_root, codeql_home, tmp_path)
    src = FIXTURE / "src"
    marks = _scope_marks()
    methods = {m: [line for line, (x, _) in marks.items() if x == m] for m, _ in marks.values()}
    spans = {m: target_spans(src, [f"Scope.java::Scope.{m}"]) for m in methods}

    def judge(sarif):
        ends = {e for a in rr.sarif_results(sarif) for e in rr.endpoints(a)}
        return {**{line: f"Scope.java:{line}" in ends for line in marks},
                **{m: classify(sarif, spans[m])["positive"] for m in methods}}
    got = _verdicts(runner, _fixture_db(runner, src), FIXTURE / "query" / "probe.ql", _slots({"permissive": PERMISSIVE}),
                    tmp_path / "packs", judge)
    assert not _beyond_the_union(got, ["permissive"], [*marks, *methods])
    union, scoped = got["permissive@union"], got["permissive@scoped"]
    kept = ("helperGuards", "helperOrFalseGuards", "invertedHelperGuards", "helperEqualOrInsideGuards",
            "helperEqualOrInsideEitherGuards", "helperCanonicalAbsoluteGuards", "helperCanonicalAbsoluteInlineGuards")
    dropped = ("helperAbsoluteGuards", "helperFlagGuards", "helperTrueEitherWayGuards", "optionalCheckGuards",
               "helperResultIgnored")
    for m in (*kept, *dropped):
        for k in (*methods[m], m):
            assert got["builtin"][k] and not union[k], (m, k)
            assert scoped[k] is (m in dropped), (m, k)


@pytest.mark.codeql
def test_the_scope_on_each_form_of_a_helpers_check_under_the_permissive_entry(data_root, codeql_home, tmp_path):
    """The scope's conditions on the helper's check (fixtures/java/EXT-SCOPE-RESOLVE, Neon's points on V2-017 and
    V2-018, and V2-020 and V2-021), under the permissive entry, on EXT-SCOPE's probe host, at the write and at the
    method: the built-in rule alerts and the union is quiet on every write; the scoped slot keeps the protection
    ("keep") of a check on a candidate canonicalized first (a local), made absolute before `normalize` (in the helper or
    at the call site), or canonicalized at the call site and converted since (`new File(s)`, `Paths.get(s)`,
    `Path.of(s)`); of an equality of the same resolved candidate and root (`||`, the root's `equals`, `Objects.equals`
    across Path and String forms, a root with or without a trailing separator chosen by a ternary, appended by `concat`,
    by `if (!root.endsWith(sep)) root = root + sep;` or by `+=`, an inverted helper whose equality yields its passing
    value, a candidate resolved at the call site); and removes it ("drop") where only the root is resolved, where the
    candidate is canonicalized on one path only (in the helper or at the call site), where a child is appended after
    canonicalizing (`new File(canonDir, child)`, `Paths.get(base, child)` or `resolve`), where a
    user method named `normalize` does the work, where `normalize` of a relative path comes before the path is made
    absolute (in the helper or at the call site), where the candidate is never canonicalized, for a negated or
    unresolved equality, an equality whose root differs on one path, and an inverted helper whose passing value lies on
    the equality's false branch."""
    from lwt import reference_rule as rr
    from lwt.protocol_a import classify, target_spans
    runner = _runner(data_root, codeql_home, tmp_path)
    src = REPO_ROOT / "fixtures" / "java" / "EXT-SCOPE-RESOLVE" / "src"
    marks, method = {}, None
    for i, line in enumerate((src / "Resolve.java").read_text().splitlines(), 1):
        if m := re.match(r"\s*static \w+ (\w+)\(", line):
            method = m.group(1)
        if m := re.search(r"//\s*(keep|drop)$", line):
            marks[method] = (str(i), m.group(1))
    assert len(marks) == 31
    spans = {m: target_spans(src, [f"Resolve.java::Resolve.{m}"]) for m in marks}

    def judge(sarif):
        ends = {e for a in rr.sarif_results(sarif) for e in rr.endpoints(a)}
        return {**{(m, "write"): f"Resolve.java:{line}" in ends for m, (line, _) in marks.items()},
                **{(m, "method"): classify(sarif, spans[m])["positive"] for m in marks}}
    got = _verdicts(runner, _fixture_db(runner, src), FIXTURE / "query" / "probe.ql", _slots({"permissive": PERMISSIVE}),
                    tmp_path / "packs", judge)
    for m, (_, verdict) in marks.items():
        for level in ("write", "method"):
            assert got["builtin"][m, level] and not got["permissive@union"][m, level], (m, level)
            assert got["permissive@scoped"][m, level] is (verdict == "drop"), (m, level)


@pytest.mark.codeql
def test_a_host_with_its_own_scope_and_builtin_modules_compiles_every_slot(repo_root, data_root, codeql_home,
                                                                        tmp_path):
    """Review V2-009: the scope's modules are private, so a host importing a library of its own that exposes modules
    named Scope and Builtin still compiles the method's slot, as it compiles the union and the built-in rule."""
    from lwt.codeql_runner import CodeQLRunner
    from lwt.refine_run import assemble
    host = tmp_path / "host"
    host.mkdir()
    (host / "ProjectTypes.qll").write_text("import java\n\nmodule Scope {\n  predicate here() { any() }\n}\n\n"
                                           "module Builtin {\n  predicate here() { any() }\n}\n")
    (host / "query.ql").write_text("import java\nimport semmle.code.java.dataflow.DataFlow\nimport ProjectTypes\n"
                                   "import ContainmentGuard\n\nfrom DataFlow::Node n\nwhere isContainmentGuarded(n) "
                                   "and Scope::here() and Builtin::here()\nselect n, \"guarded\"\n")
    (host / "ContainmentGuard.qll").write_text(NONE_SLOT)
    runner = CodeQLRunner(LwtPaths(repo=repo_root, data=data_root), codeql_home, threads=4, ram_mb=8192,
                          cache_root=tmp_path / "cache", scratch_root=tmp_path / "scratch")
    learned = slot_library(st.reference_entry())
    for name, text in (("builtin", BUILTIN), ("union", extension_library(BUILTIN, learned, scoped=False)),
                       ("scoped_union", extension_library(BUILTIN, learned))):
        (tmp_path / f"{name}.qll").write_text(text)
        runner.compile(assemble(host / "query.ql", tmp_path / f"{name}.qll", tmp_path / name))      # raises if not


@pytest.mark.codeql
def test_every_swap_of_a_recorded_two_entry_draw_is_built_and_compiles(data_root, codeql_home, tmp_path):
    """Widoco draw 2, where both of fit2's entries are eligible: `extension_packs` builds every swap (EXTENSIONS) on
    its recorded host from its records as three distinct packs, the all-entries rung, the offered entry alone and the
    union of both; each one compiles."""
    draw = data_root / "data/stage6/stage6-extra-widoco/CVE-2022-4772-d2"
    if not (draw / "arms.json").is_file():
        pytest.skip("no Widoco draw 2 on this machine")
    got = st.extension_packs(draw, tmp_path / "out", LwtPaths(repo=REPO_ROOT, data=data_root))
    packs = got["arms"]
    assert len(got["combined"]["members"]) == 2 and {p["status"] for p in packs.values()} == {"built"}
    assert set(packs) == set(EXTENSIONS) and len({p["query"] for p in packs.values()}) == len(EXTENSIONS)
    runner = _runner(data_root, codeql_home, tmp_path)
    for p in packs.values():
        runner.compile(Path(p["query"]))                                                   # raises if not


def _zip4j_host(data_root: Path) -> Path:
    """The archived factored host of the zip4j dry run, a development subject's QLCoder query (skipped without it)."""
    record = data_root / "data/stage6/dryrun-integrated-zip4j/CVE-2018-1002202-d1/factoring.json"
    if not record.is_file():
        pytest.skip("no zip4j dry run on this machine")
    f = json.loads(record.read_text())
    assert f["status"] == "accepted" and file_sha256(Path(f["host"]["query"])) == f["host"]["hash"]
    return Path(f["host"]["query"])


@pytest.mark.codeql
def test_the_reviewers_round_2_cases_under_the_archived_zip4j_host(data_root, codeql_home, tmp_path):
    """gpt-6.2-astra's round-2 probe (fixtures/java/EXT-SCOPE-ZIP4J/src/ScopeCases.java) under the archived zip4j host,
    with the getter controls of amendments 5 and 6 beside it (GetterControls.java), at the write and at the method,
    each asserted on its own (V2-015): the built-in rule alerts on every case; the scoped slot is never quiet where the
    union alerts, credits the direct return (every entry), the early return and the inverted helper (the entries that
    recognize them) and a `final` copy (every entry, as the union does), and leaves a helper that replaces its
    parameter (V2-006), `verify ? check : true` (V2-007) and an overridable check (V2-011) alerting. The guarded getter
    written after the join (V2-005) gets the union's verdict, quiet for fit1's entry and fit2's CVE-2022-4244 entry,
    with a separator-bounded check (`differentOperationBounded`: the write receives the destination folder, which no
    entry name reaches, or the parent of a file checked to lie inside it) and, the same to the scope, without one
    (`differentOperation`, which also accepts the sibling witness; V2-019). The getter over another entry's path or
    over the same unchecked file alerts in both arms for every entry: that unchecked value reaches the write."""
    from lwt import reference_rule as rr
    from lwt.protocol_a import classify, target_spans
    host, frozen = _zip4j_host(data_root), _frozen_entries(data_root)
    src = REPO_ROOT / "fixtures" / "java" / "EXT-SCOPE-ZIP4J" / "src"
    marks = {line.split("// sink ")[1]: (java, n) for java in ("ScopeCases", "GetterControls")
             for n, line in enumerate((src / f"{java}.java").read_text().splitlines(), 1) if "// sink " in line}
    runner = _runner(data_root, codeql_home, tmp_path)

    def judge(sarif):
        ends = {e for a in rr.sarif_results(sarif) for e in rr.endpoints(a)}
        return {**{(m, "write"): f"{java}.java:{line}" in ends for m, (java, line) in marks.items()},
                **{(m, "method"): classify(sarif, target_spans(src, [f"{java}.java::{java}.{m}"]))["positive"]
                   for m, (java, _) in marks.items()}}
    got = _verdicts(runner, _fixture_db(runner, src), host, _slots(frozen), tmp_path / "packs", judge, workers=4)
    fit1, call, check = "fit1/CVE-2018-1002200", "fit2/CVE-2018-1002200", "fit2/CVE-2022-4244"
    getters = ("differentOperation", "differentOperationBounded")
    assert set(frozen) == {fit1, call, check, *ORS} and not _beyond_the_union(got, frozen, got["builtin"])
    assert not _or_differs(got, got["builtin"])
    for level in ("write", "method"):
        assert all(got["builtin"][m, level] for m in marks), level
        assert not any(got[f"{e}@scoped"]["direct", level] for e in frozen), level
        assert not any(got[f"{e}@scoped"][m, level] for e in (fit1, check, *ORS)
                       for m in ("earlyReturn", "inverted")), level
        assert not any(got[f"{e}@{arm}"]["copied", level] for e in frozen for arm in ("union", "scoped")), level
        assert all(got[f"{e}@scoped"][m, level] for e in frozen
                   for m in ("differentParameter", "optional", "overridden")), level
        for e in frozen:                                  # the guarded getter: the union's verdict (amendment 5)
            for m in getters:
                assert got[f"{e}@scoped"][m, level] is got[f"{e}@union"][m, level], (e, m, level)
        assert not any(got[f"{e}@scoped"][m, level] for e in (fit1, check, *ORS) for m in getters), level
        assert all(got[f"{e}@{arm}"][m, level] for e in frozen for arm in ("union", "scoped")
                   for m in ("differentOperationOverAnotherEntry", "differentOperationOverTheSameEntry")), level


@pytest.mark.codeql
def test_the_reviewers_round_3_pairs_under_the_archived_zip4j_host(data_root, codeql_home, tmp_path):
    """gpt-6.2-astra's round-3 generated pairs (fixtures/java/EXT-SCOPE-PAIRS: each anchor and its twin, the helper's
    result ignored) under the same host, at the write and at the method (`extract`), each asserted on its own: the
    built-in rule alerts on all four programs; each frozen entry's scoped slot gives its union's verdict on each, so
    the pre-check alias (a copy made before the check, the checked file logged on the passing branch, the write through
    the copy) gains no repair the union lacks (V2-013); and for fit1's entry and fit2's CVE-2022-4244 entry, the
    reviewer's two, the write of the checked file's name (`new FileOutputStream(f.getPath())`, V2-014) is quiet in both
    arms while its twin alerts, and the pre-check alias alerts in both arms, as its twin does."""
    from lwt import reference_rule as rr
    from lwt.protocol_a import classify, target_spans
    host, frozen = _zip4j_host(data_root), _frozen_entries(data_root)
    src = REPO_ROOT / "fixtures" / "java" / "EXT-SCOPE-PAIRS" / "src"
    programs = ("LoggedOutput", "LoggedOutputTwin", "TextOutput", "TextOutputTwin")
    lines = {p: next(n for n, x in enumerate((src / f"{p}.java").read_text().splitlines(), 1) if "// sink" in x)
             for p in programs}
    runner = _runner(data_root, codeql_home, tmp_path)

    def judge(sarif):
        ends = {e for a in rr.sarif_results(sarif) for e in rr.endpoints(a)}
        return {**{(p, "write"): f"{p}.java:{lines[p]}" in ends for p in programs},
                **{(p, "method"): classify(sarif, target_spans(src, [f"{p}.java::{p}.extract"]))["positive"]
                   for p in programs}}
    got = _verdicts(runner, _fixture_db(runner, src), host, _slots(frozen), tmp_path / "packs", judge, workers=4)
    assert not _or_differs(got, got["builtin"])
    for level in ("write", "method"):
        assert all(got["builtin"][p, level] for p in programs), level
        for e in frozen:
            assert [got[f"{e}@scoped"][p, level] for p in programs] == [got[f"{e}@union"][p, level] for p in programs]
        for e in ("fit1/CVE-2018-1002200", "fit2/CVE-2022-4244", *ORS):
            for arm in ("union", "scoped"):
                assert {p: got[f"{e}@{arm}"][p, level] for p in programs} == {
                    "LoggedOutput": True, "LoggedOutputTwin": True, "TextOutput": False, "TextOutputTwin": True}, (
                    e, arm, level)


@pytest.mark.codeql
def test_the_reviewers_round_4_post_join_pairs_under_the_archived_zip4j_host(data_root, codeql_home, tmp_path):
    """gpt-6.2-astra's round-4 generated pairs (fixtures/java/EXT-SCOPE-JOIN: each anchor and its twin, the helper's
    result ignored) under the same host, at the write and at the method (`extract`), each asserted on its own (V2-016):
    a write the generated T04 helper guards inside a branch, with the checked file read after the join (its absolute
    path logged), in a `finally` block or after a `catch`, and the passing-branch control (the log inside the branch).
    The built-in rule alerts on all eight programs; each frozen entry's scoped slot gives its union's verdict on each;
    and for fit1's entry and fit2's CVE-2022-4244 entry, the reviewer's two, every anchor is quiet in both arms (the
    pair completes) while every twin alerts in both."""
    from lwt import reference_rule as rr
    from lwt.protocol_a import classify, target_spans
    host, frozen = _zip4j_host(data_root), _frozen_entries(data_root)
    src = REPO_ROOT / "fixtures" / "java" / "EXT-SCOPE-JOIN" / "src"
    anchors = ("JoinedLog", "FinallyLog", "CatchLog", "PassingLog")
    programs = (*anchors, *(f"{a}Twin" for a in anchors))
    lines = {p: next(n for n, x in enumerate((src / f"{p}.java").read_text().splitlines(), 1) if "// sink" in x)
             for p in programs}
    runner = _runner(data_root, codeql_home, tmp_path)

    def judge(sarif):
        ends = {e for a in rr.sarif_results(sarif) for e in rr.endpoints(a)}
        return {**{(p, "write"): f"{p}.java:{lines[p]}" in ends for p in programs},
                **{(p, "method"): classify(sarif, target_spans(src, [f"{p}.java::{p}.extract"]))["positive"]
                   for p in programs}}
    got = _verdicts(runner, _fixture_db(runner, src), host, _slots(frozen), tmp_path / "packs", judge, workers=4)
    assert not _or_differs(got, got["builtin"])
    for level in ("write", "method"):
        assert all(got["builtin"][p, level] for p in programs), level
        for e in frozen:
            assert [got[f"{e}@scoped"][p, level] for p in programs] == [got[f"{e}@union"][p, level] for p in programs]
        for e in ("fit1/CVE-2018-1002200", "fit2/CVE-2022-4244", *ORS):
            for arm in ("union", "scoped"):
                assert {p: got[f"{e}@{arm}"][p, level] for p in programs} == {
                    p: p.endswith("Twin") for p in programs}, (e, arm, level)


def _pair_verdicts(data_root, codeql_home, tmp_path, folder: str, programs, entries, method="extract"):
    """Each slot of ENTRIES' (`_slots`) on the fixture FOLDER's programs (each a class whose marked line is its
    designated write) under the archived zip4j host: (program, "write" or "method") -> alerts."""
    from lwt import reference_rule as rr
    from lwt.protocol_a import classify, target_spans
    host = _zip4j_host(data_root)
    src = REPO_ROOT / "fixtures" / "java" / folder / "src"
    marks = {}
    for p in programs:
        cls, _, name = p.partition(".")
        lines = (src / f"{cls}.java").read_text().splitlines()
        marks[p] = (cls, name or method, next(n for n, x in enumerate(lines, 1) if x.rstrip().endswith(
            f"// sink {name}" if name else "// sink")))
    runner = _runner(data_root, codeql_home, tmp_path)

    def judge(sarif):
        ends = {e for a in rr.sarif_results(sarif) for e in rr.endpoints(a)}
        return {**{(p, "write"): f"{cls}.java:{line}" in ends for p, (cls, _, line) in marks.items()},
                **{(p, "method"): classify(sarif, target_spans(src, [f"{cls}.java::{cls}.{m}"]))["positive"]
                   for p, (cls, m, _) in marks.items()}}
    return _verdicts(runner, _fixture_db(runner, src), host, _slots(entries), tmp_path / "packs", judge, workers=4)


@pytest.mark.codeql
def test_the_reviewers_round_5_absolute_guard_under_the_archived_zip4j_host(data_root, codeql_home, tmp_path):
    """gpt-6.2-astra's round-5 generated pair (fixtures/java/EXT-SCOPE-GUARD) under the archived zip4j host. In the twin
    (T04B) the strict helper's result is ignored, and the caller's own absolute-path prefix helper guards the regular-
    file branch; it accepts the parent witness, since an absolute path keeps `..`. The designated write
    (FileOutputStream) and the method alert in the scoped arm for every frozen entry, each asserted on its own, though
    fit2's CVE-2022-4244 entry, which accepts absolute-path checks, has a quiet union at the write (V2-017). The anchor
    (T04) keeps the credit of fit1's entry and fit2's CVE-2022-4244 entry in both arms. Beside them, a candidate
    canonicalized first and then checked through `getAbsolutePath` (CanonicalAbsolute, a local or inline) is resolved:
    the hand-written control, which recognizes it, is quiet in both arms; every frozen entry's scoped slot gives its
    union's verdict on all four programs."""
    frozen = _frozen_entries(data_root)
    entries = {"hand-written": st.reference_entry(), **frozen}
    programs = ("AbsoluteGuard", "AbsoluteGuardTwin", "CanonicalAbsolute.extract", "CanonicalAbsolute.extractInline")
    got = _pair_verdicts(data_root, codeql_home, tmp_path, "EXT-SCOPE-GUARD", programs, entries)
    assert not _beyond_the_union(got, entries, got["builtin"]) and not _or_differs(got, got["builtin"])
    for level in ("write", "method"):
        assert all(got["builtin"][p, level] for p in programs), level
        assert all(got[f"{e}@scoped"]["AbsoluteGuardTwin", level] for e in entries), level
        for e in ("fit1/CVE-2018-1002200", "fit2/CVE-2022-4244", *ORS):
            assert not any(got[f"{e}@{arm}"]["AbsoluteGuard", level] for arm in ("union", "scoped")), (e, level)
        assert not any(got[f"hand-written@{arm}"][p, level] for arm in ("union", "scoped")
                       for p in ("CanonicalAbsolute.extract", "CanonicalAbsolute.extractInline")), level
        for e in frozen:
            assert [got[f"{e}@scoped"][p, level] for p in programs[2:]] == [got[f"{e}@union"][p, level]
                                                                            for p in programs[2:]], (e, level)
    assert not got["fit2/CVE-2022-4244@union"]["AbsoluteGuardTwin", "write"]          # the union's miss, at the write
    assert got["fit2/CVE-2022-4244@union"]["AbsoluteGuardTwin", "method"]             # (its mkdirs still alerts)


@pytest.mark.codeql
def test_the_reviewers_round_5_equality_pair_under_the_archived_zip4j_host(data_root, codeql_home, tmp_path):
    """gpt-6.2-astra's round-5 generated pair (fixtures/java/EXT-SCOPE-EQUAL): the T04 helper returns true for the
    canonical equality of the candidate with the destination, and otherwise the separator-bounded prefix check (V2-018).
    Under the archived zip4j host, at the write and at the method, each asserted on its own: the built-in rule alerts
    on both programs; each frozen entry's scoped slot gives its union's verdict; and for fit1's entry and fit2's
    CVE-2022-4244 entry the anchor is quiet in both arms (the pair completes) while the twin alerts in both."""
    frozen = _frozen_entries(data_root)
    programs = ("EqualOrInside", "EqualOrInsideTwin")
    got = _pair_verdicts(data_root, codeql_home, tmp_path, "EXT-SCOPE-EQUAL", programs, frozen)
    assert not _beyond_the_union(got, frozen, got["builtin"]) and not _or_differs(got, got["builtin"])
    for level in ("write", "method"):
        assert all(got["builtin"][p, level] for p in programs), level
        for e in frozen:
            assert [got[f"{e}@scoped"][p, level] for p in programs] == [got[f"{e}@union"][p, level] for p in programs]
        for e in ("fit1/CVE-2018-1002200", "fit2/CVE-2022-4244", *ORS):
            for arm in ("union", "scoped"):
                assert {p: got[f"{e}@{arm}"][p, level] for p in programs} == {
                    "EqualOrInside": False, "EqualOrInsideTwin": True}, (e, arm, level)


@pytest.mark.codeql
def test_the_reviewers_round_6_pairs_under_the_archived_zip4j_host(data_root, codeql_home, tmp_path):
    """gpt-6.2-astra's round-6 anchor/twin programs (fixtures/java/EXT-SCOPE-PAIRS-R6) under the archived zip4j host, at
    the write and at the method, each asserted on its own: a candidate canonicalized by the caller (CallerControl), made
    absolute before `normalize` by the caller (AbsoluteNormalized, V2-020), canonicalized by the caller and compared for
    equality in the helper (CallerEquality, V2-021), a root with its separator appended by `concat` (ConcatRoot) or by
    an `if` (ConditionalSeparator; V2-018). Where the reviewer found each entry's union quiet on the anchor and alerting
    on its twin, the scoped slot is quiet on the anchor too; every twin alerts in every arm; and each frozen entry's
    scoped slot gives its union's verdict on all ten programs."""
    fit1, call, check = "fit1/CVE-2018-1002200", "fit2/CVE-2018-1002200", "fit2/CVE-2022-4244"
    frozen = _frozen_entries(data_root)
    anchors = ("CallerControl", "AbsoluteNormalized", "CallerEquality", "ConcatRoot", "ConditionalSeparator")
    programs = (*anchors, *(f"{a}Twin" for a in anchors))
    got = _pair_verdicts(data_root, codeql_home, tmp_path, "EXT-SCOPE-PAIRS-R6", programs, frozen)
    credited = {("CallerControl", check), ("AbsoluteNormalized", check), ("CallerEquality", check),
                ("ConcatRoot", fit1), ("ConcatRoot", check), ("ConditionalSeparator", fit1),
                ("ConditionalSeparator", call), ("ConditionalSeparator", check)}
    for level in ("write", "method"):
        for e in frozen:
            assert [got[f"{e}@scoped"][p, level] for p in programs] == [got[f"{e}@union"][p, level] for p in programs]
        assert all(got[s][f"{a}Twin", level] for s in got for a in anchors), level
        for a, e in credited:
            assert got["builtin"][a, level] and not got[f"{e}@union"][a, level], (a, e, level)
            assert not got[f"{e}@scoped"][a, level], (a, e, level)


@pytest.mark.codeql
def test_the_reviewers_round_7_parent_equality_under_the_archived_zip4j_host(data_root, codeql_home, tmp_path):
    """gpt-6.2-astra's round-7 probe (fixtures/java/EXT-SCOPE-PAIRS-R7: ParentEquality, review V2-022) with its anchor
    and four more twins, under the archived zip4j host, at the write and at the method, each asserted on its own. Each
    helper returns true on an equality, else makes the separator-bounded prefix test of the candidate the caller
    canonicalized. ParentEquality's equality compares the candidate's parent with the root's (a sibling of the root
    passes), RootParentEquality's the candidate with the root's parent, CandidateParentEquality's the candidate's
    parent with the root (stricter, but an operand never takes a parent: one plain rule, its credit given up),
    PathParentEquality's the Paths' parents, LocalParentEquality's the parents with one held in a local. The anchor,
    WholeEquality, compares the candidate with the root. The built-in rule alerts on all six; every twin alerts in
    every frozen entry's scoped slot, where fit2's CVE-2022-4244 entry and the OR had silenced ParentEquality; on the
    anchor each scoped slot gives its union's verdict, quiet for fit2's CVE-2022-4244 entry and the OR. The union, the
    unscoped ablation, is quiet on the twins for those three by design; that is recorded (D-086 amendment 10), not
    asserted. No scoped slot is quiet where its union alerts, and the OR alerts exactly where both entries alone
    alert."""
    frozen = _frozen_entries(data_root)
    twins = ("ParentEquality", "RootParentEquality", "CandidateParentEquality", "PathParentEquality",
             "LocalParentEquality")
    programs = ("WholeEquality", *twins)
    got = _pair_verdicts(data_root, codeql_home, tmp_path, "EXT-SCOPE-PAIRS-R7", programs, frozen)
    assert not _beyond_the_union(got, frozen, got["builtin"]) and not _or_differs(got, got["builtin"])
    for level in ("write", "method"):
        assert all(got["builtin"][p, level] for p in programs), level
        assert [(e, t) for e in frozen for t in twins if not got[f"{e}@scoped"][t, level]] == [], level
        for e in frozen:
            assert got[f"{e}@scoped"]["WholeEquality", level] == got[f"{e}@union"]["WholeEquality", level], (e, level)
        for e in ("fit2/CVE-2022-4244", *ORS):
            assert not any(got[f"{e}@{arm}"]["WholeEquality", level] for arm in ("union", "scoped")), (e, level)


DEVELOPMENT_HOSTS = {"CVE-2018-1002200": "runs/l-CVE-2018-1002200-fit1-1-20261122-235654/out/factored/query.ql",
                     "CVE-2018-1002202": "runs/f-CVE-2018-1002202-claude-sonnet-5-5-20261123-000827/out/factored/query.ql"}


@pytest.mark.codeql
def test_the_scoped_slot_is_quiet_only_where_the_union_is_on_every_development_variant(data_root, codeql_home,
                                                                                       tmp_path):
    """Restriction (V2-013) on every development variant of plexus-archiver and zip4j that has a database: each frozen
    entry's scoped and unscoped slots on the subject's archived QLCoder host (an accepted factoring of a development
    run; the hosts the credit check uses), at the method level (an alert touching a target method) and at the write
    (the subject's designated operation, as the scorer finds its lines), each level on its own: wherever the scoped
    slot is quiet, the union is too, and wherever it alerts, the built-in rule does (never louder than the built-in
    rule; review V2-029). Cases come from the public manifests; no label is read. Results go to the data root's CodeQL
    result cache, keyed by query, pack contents and database, so a second run reads them."""
    from lwt.challenges import SUBJECTS, operation_lines
    from lwt.protocol_a import classify, load_db, target_spans
    from lwt.refine_run import assemble
    from lwt.stage6_scoring import at_operation
    frozen = _frozen_entries(data_root)
    hosts = {cve: data_root / rel for cve, rel in DEVELOPMENT_HOSTS.items()}
    if not all(h.is_file() for h in hosts.values()):
        pytest.skip("no archived development hosts on this machine")
    runner = _runner(data_root, codeql_home, None)
    slots = _slots(frozen)                                      # the built-in rule's slot too (V2-029)
    jobs = []
    for cve, host in hosts.items():
        packs = {}
        for name, text in slots.items():
            lib = tmp_path / cve / name.replace("/", "-").replace("@", "_")
            lib.parent.mkdir(parents=True, exist_ok=True)
            lib.with_suffix(".qll").write_text(text)
            packs[name] = assemble(host, lib.with_suffix(".qll"), lib)
        manifests = data_root / "data" / "challenges"
        for suffix in ("", ".twins"):
            dbs = {r["challenge_id"]: r.get("db") for r in map(json.loads, filter(str.strip, (
                manifests / f"{cve}{suffix}.dbs.jsonl").read_text().splitlines()))}
            for case in map(json.loads, filter(str.strip, (manifests / f"{cve}{suffix}.public.jsonl").read_text()
                                                .splitlines())):
                db = dbs.get(case["challenge_id"])
                if db and (Path(db).parent / "LWT_DB.json").is_file():
                    jobs += [(cve, case, load_db(Path(db)), name, q) for name, q in packs.items()]
    assert len({j[1]["challenge_id"] for j in jobs}) >= 40

    def one(job):
        cve, case, db, name, query = job
        sarif = runner.analyze(db, query).sarif_path
        spec, source = SUBJECTS[cve], Path(case["source"])
        first, last = operation_lines(source, spec.operation)
        if spec.operation_call:
            first, last = first - spec.operation_call[0], last + spec.operation_call[1]
        return (case["challenge_id"], name), {
            "method": classify(sarif, target_spans(source, case["target_methods"]))["positive"],
            "write": at_operation(sarif, spec.operation.file, first, last)["operation"]}
    with ThreadPoolExecutor(10) as pool:
        got = dict(pool.map(one, jobs))
    ids = {cid for cid, _ in got}
    for level in ("method", "write"):
        assert not [(cid, e) for cid in ids for e in frozen
                    if got[cid, f"{e}@scoped"][level] is False and got[cid, f"{e}@union"][level] is True], level
        assert not [(cid, e) for cid in ids for e in frozen
                    if got[cid, f"{e}@scoped"][level] is True and got[cid, "builtin"][level] is False], level


def _widoco_host(data_root: Path) -> Path:
    """Widoco draw 1's archived factored host, which flags the check's own reads: the receivers of getCanonicalPath,
    getAbsolutePath and toPath are sinks there, outside an `if` condition that makes a prefix test."""
    record = data_root / "data/stage6/stage6-extra-widoco/CVE-2022-4772-d1/factoring.json"
    if not record.is_file():
        pytest.skip("no Widoco draw 1 on this machine")
    f = json.loads(record.read_text())
    assert f["status"] == "accepted" and file_sha256(Path(f["host"]["query"])) == f["host"]["hash"]
    return Path(f["host"]["query"])


@pytest.mark.codeql
def test_the_scoped_slot_is_quiet_only_where_the_union_is_under_a_host_that_flags_the_checks_reads(
        data_root, codeql_home, tmp_path):
    """fixtures/java/EXT-SCOPE-CHECKREADS under Widoco draw 1's host, which flags the helper's own reads of its
    candidate: for each frozen entry, fit2's two entries ORed in either order, the hand-written rule packaged as an
    entry and the permissive entry, at every marked write and at its method, each level on its own, the scoped slot is
    quiet only where the union is (V2-013: each entry protects only nodes it recognizes), and the OR alerts exactly
    where both of fit2's entries alone alert; and `taintedRoot`, whose root comes from the entry name, alerts in the
    built-in rule and every scoped slot at the write and at the method (V2-027). (The fixture was written for the
    check-reads setting, dropped after review round 7; it stays as a restriction fixture for the method.)"""
    from lwt import reference_rule as rr
    from lwt.protocol_a import classify, target_spans
    entries = {**_frozen_entries(data_root), "hand-written": st.reference_entry(), "permissive": PERMISSIVE}
    host, runner = _widoco_host(data_root), _runner(data_root, codeql_home, tmp_path)
    src = REPO_ROOT / "fixtures" / "java" / "EXT-SCOPE-CHECKREADS" / "src"
    lines = (src / "CheckReads.java").read_text().splitlines()
    marks = {m.group(1): n for n, x in enumerate(lines, 1) if (m := re.search(r"// write (\w+)$", x))}

    def judge(sarif):
        ends = {e for a in rr.sarif_results(sarif) for e in rr.endpoints(a)}
        return {**{(c, "write"): f"CheckReads.java:{n}" in ends for c, n in marks.items()},
                **{(c, "method"): classify(sarif, target_spans(src, [f"CheckReads.java::CheckReads.{c}"]))["positive"]
                   for c in marks}}
    got = _verdicts(runner, _fixture_db(runner, src), host, _slots(entries), tmp_path / "packs", judge, workers=4)
    assert set(marks) == {"direct", "early", "local", "equal", "path", "sharedSafe", "sharedTwin", "ignoredTwin",
                          "taintedRoot", "absolute", "twice", "writes", "assigns", "escapes"}      # 14 (V2-028)
    keys = [(c, level) for c in marks for level in ("write", "method")]
    assert not _beyond_the_union(got, entries, keys)
    assert not _or_differs(got, keys)
    for level in ("write", "method"):
        assert got["builtin"]["taintedRoot", level], level
        assert [e for e in entries if not got[f"{e}@scoped"]["taintedRoot", level]] == [], level


ROOT_FIXTURE = REPO_ROOT / "fixtures" / "java" / "EXT-SCOPE-ROOT" / "src"
TRUSTED_ROOTS = ("parameterRoot", "constantChildRoot", "fieldRoot")
UNTRUSTED_ROOTS = ("taintedRoot", "ownParentLocal", "ownParentParameter", "ownRoot", "getterRoot")


@pytest.mark.codeql
@pytest.mark.parametrize("host_name", ["ext-scope", "zip4j"])
def test_the_scope_takes_a_containment_check_only_in_a_trusted_root(data_root, codeql_home, tmp_path, host_name):
    """fixtures/java/EXT-SCOPE-ROOT (review V2-027) under EXT-SCOPE's probe host and the archived zip4j host, at the
    write and at the method, each level on its own, for each frozen entry, fit2's OR in both orders, the hand-written
    and the permissive entry. The built-in rule alerts on every caller. Where the helper's root comes from the entry
    name, from the candidate (its parent, the candidate a local or a parameter; or the base the candidate is built on)
    or from a method call, every scoped slot alerts. Where it is the caller's parameter, a field or a child of one named
    by a constant, every scoped slot gives its union's verdict, and the permissive entry's is quiet at the write (and at
    the method under EXT-SCOPE's host; zip4j's also flags the file's construction, before the check). No scoped slot is
    quiet where its union alerts, and the OR alerts exactly where both of fit2's entries alone alert."""
    from lwt import reference_rule as rr
    from lwt.protocol_a import classify, target_spans
    entries = {**_frozen_entries(data_root), "hand-written": st.reference_entry(), "permissive": PERMISSIVE}
    host = FIXTURE / "query" / "probe.ql" if host_name == "ext-scope" else _zip4j_host(data_root)
    runner = _runner(data_root, codeql_home, tmp_path)
    lines = (ROOT_FIXTURE / "RootOrigin.java").read_text().splitlines()
    marks = {m.group(1): n for n, x in enumerate(lines, 1) if (m := re.search(r"// write (\w+)$", x))}
    assert set(marks) == {*TRUSTED_ROOTS, *UNTRUSTED_ROOTS}

    def judge(sarif):
        ends = {e for a in rr.sarif_results(sarif) for e in rr.endpoints(a)}
        return {**{(c, "write"): f"RootOrigin.java:{n}" in ends for c, n in marks.items()},
                **{(c, "method"): classify(sarif, target_spans(ROOT_FIXTURE, [f"RootOrigin.java::RootOrigin.{c}"]))[
                    "positive"] for c in marks}}
    got = _verdicts(runner, _fixture_db(runner, ROOT_FIXTURE), host, _slots(entries), tmp_path / "packs", judge,
                    workers=4)
    keys = [(c, level) for c in marks for level in ("write", "method")]
    assert not _beyond_the_union(got, entries, keys)
    assert not _or_differs(got, keys)
    for level in ("write", "method"):
        assert all(got["builtin"][c, level] for c in marks), level
        assert [(e, c) for e in entries for c in UNTRUSTED_ROOTS if not got[f"{e}@scoped"][c, level]] == [], level
        assert [(e, c) for e in entries for c in TRUSTED_ROOTS
                if got[f"{e}@scoped"][c, level] != got[f"{e}@union"][c, level]] == [], level
    for level in ("write", "method") if host_name == "ext-scope" else ("write",):
        assert not any(got[f"permissive@{arm}"][c, level] for arm in ("union", "scoped") for c in TRUSTED_ROOTS), level
