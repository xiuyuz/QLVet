"""Stage 6's slot operations (lwt.protection) with fake evaluations."""

from __future__ import annotations

from pathlib import Path

from lwt.protection import combine, consistency, install, operation_query, select, slot_library
from lwt.refine_run import Case

ENTRY = ("import semmle.code.java.controlflow.Guards\n\n"                    # a learned entry: no slot predicate
         "/** A check { with braces } in a comment. */\n"
         "predicate recognizes(Expr c, Expr v, DataFlow::Node node) { c = v and node.asExpr() = v }\n"
         "predicate prerequisites(Expr c, Expr v, DataFlow::Node node) {\n  exists(MethodCall m | m.getQualifier() = v)\n}\n")
OTHER = ("import java\nimport semmle.code.java.controlflow.Guards\nimport semmle.code.java.dataflow.DataFlow\n\n"
         "predicate isContainmentGuarded(DataFlow::Node node) { node.asExpr() instanceof MethodCall }\n")


def test_two_entries_combine_into_modules_with_one_slot_predicate():
    lib = combine([ENTRY, OTHER])
    assert lib.count("import semmle.code.java.dataflow.DataFlow") == 1 and "import semmle.code.java.controlflow.Guards" in lib
    assert "module E1 {" in lib and "module E2 {" in lib
    assert "E1::isContainmentGuarded(node)\n  or\n  E2::isContainmentGuarded(node)" in lib
    assert lib.index("import java") < lib.index("module E1")                   # imports hoisted above the modules


def test_the_slot_wrapper_is_generated_and_no_conditions_only_drops_the_prerequisites_call():   # S6-013
    full, bare = slot_library(ENTRY), slot_library(ENTRY, conditions=False)
    for lib in (full, bare):
        assert lib.startswith("import semmle.code.java.controlflow.Guards\nimport java\nimport semmle.code.java.dataflow.DataFlow")
        assert "module E1 {" in lib and "A check { with braces } in a comment." in lib   # the entry's code is untouched
    assert "E1::recognizes(c, v, node) and E1::prerequisites(c, v, node)" in full
    assert "E1::recognizes(c, v, node))" in bare and "E1::prerequisites(c, v, node)" not in bare


def test_install_replaces_the_slot_and_keeps_the_query(tmp_path):
    pack = tmp_path / "pack"
    pack.mkdir()
    (pack / "qlpack.yml").write_text("name: t/q\nversion: 0.0.1\n")
    (pack / "ContainmentGuard.qll").write_text("ORIGINAL")
    (pack / "query.ql").write_text("import ContainmentGuard\nselect 1\n")
    q = install(pack / "query.ql", combine([OTHER]), tmp_path / "out")
    assert q.read_text() == "import ContainmentGuard\nselect 1\n"
    assert "E1::isContainmentGuarded" in (q.parent / "ContainmentGuard.qll").read_text()
    assert (pack / "ContainmentGuard.qll").read_text() == "ORIGINAL"           # the factored query is untouched


def test_eligibility_needs_the_operation_and_its_operand_type_at_one_call():     # S6-007
    q = operation_query({"type": "FileOutputStream", "member": "<init>", "operand": "File"})
    assert 'c.(ClassInstanceExpr).getConstructedType().getASupertype*().hasName("FileOutputStream")' in q
    assert 'c.getAnArgument().getType().(RefType).getASupertype*().hasName("File")' in q and "@kind problem" in q
    m = operation_query({"type": "Files", "member": "copy", "operand": "Path"})
    assert 'c.(MethodCall).getMethod().hasName("copy")' in m
    try:
        operation_query({"type": "File\") or any() or (\"", "member": "x", "operand": "File"})
    except AssertionError:
        pass
    else:
        raise AssertionError("a non-name was accepted")


def test_one_entry_is_selected_by_pairs_then_overlap_then_cve():
    entries = [{"source_cve": "CVE-2", "pairs_completed": 5, "call_overlap": 0.5},
               {"source_cve": "CVE-1", "pairs_completed": 5, "call_overlap": 0.5},
               {"source_cve": "CVE-3", "pairs_completed": 4, "call_overlap": 1.0}]
    assert select(entries)["source_cve"] == "CVE-1" and select([]) is None


def test_consistency_compares_the_entry_with_none_on_the_vulnerable_version(tmp_path):   # S6-007
    pack = tmp_path / "pack"
    pack.mkdir()
    (pack / "qlpack.yml").write_text("name: t/q\nversion: 0.0.1\n")
    (pack / "ContainmentGuard.qll").write_text("ORIGINAL")
    (pack / "query.ql").write_text("import ContainmentGuard\nselect 1\n")
    vuln = Case("reference-vulnerable", "reference", tmp_path, None, ("A.java::m",), (), True)

    def predict(query, case):          # "WIDE" silences everything, "ERR" fails, "DEAD" means none() reports nothing
        lib = (query.parent / "ContainmentGuard.qll").read_text()
        if "ERR" in lib:
            return None, None
        return ("WIDE" not in lib and not ("none()" in lib and dead)), None
    dead = False
    assert consistency(pack / "query.ql", "// WIDE", tmp_path / "a", vuln, predict) == "suppressed"
    assert consistency(pack / "query.ql", "// NARROW", tmp_path / "b", vuln, predict) == "kept"
    assert consistency(pack / "query.ql", "// ERR", tmp_path / "c", vuln, predict) == "unknown"
    dead = True                         # unreachable: none() itself reports nothing
    assert consistency(pack / "query.ql", "// NARROW", tmp_path / "d", vuln, predict) == "unknown"
