"""Executable memory with fake evaluations and no model (lwt.memory; docs/STAGE5_DESIGN.md §2–§8, §12)."""

from __future__ import annotations

import hashlib
import itertools
import json
import random
import re
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

from lwt import components, memory
from lwt.provenance import file_sha256
from lwt.refine_run import Case
from lwt.schemas import LABEL_TOKENS, AdmissionState, Applicability, SchemaError

M = memory.MECHANISM
HOLDOUT = "CVE-2022-26049"
SUBJECTS = {
    "CVE-2018-1002200": {"role": "development", "origin_group": "zip-slip-2018", "related_group": "plexus",
                         "mechanism": M, "repository": "codehaus-plexus/plexus-archiver"},
    "CVE-2018-1002201": {"role": "library_source", "origin_group": "zip-slip-2018", "related_group": "zt-zip",
                         "mechanism": M, "repository": "zeroturnaround/zt-zip"},
    "CVE-2018-1002202": {"role": "development", "origin_group": "zip-slip-2018", "related_group": "zip4j",
                         "mechanism": M, "repository": "srikanth-lingala/zip4j"},
    "CVE-2022-4244": {"role": "library_source", "origin_group": "plexus-utils-2022", "related_group": "plexus",
                      "mechanism": M, "repository": "codehaus-plexus/plexus-utils"},
    HOLDOUT: {"role": "course_holdout", "origin_group": "goomph-2022", "related_group": "goomph", "mechanism": M,
              "repository": "diffplug/goomph"},
}
BLOCK = {"name": "sonnet55", "harness": "claude-code", "model": "claude-sonnet-5-5"}
FORMS = memory.FORMS
VULN_FORM, FIX_FORM, T03_FORM = (FORMS["probe", f, None] for f in ("VULN", "FIX", "T03"))
SAFE, VULNERABLE = "ZS-1a2b3c4d5e", "ZS-6f7a8b9c0d"        # two selected developmental examples
FRESH = itertools.count()                                   # fresh directory names


def _code(*apis: str, comment: str = "", name: str = "isContainmentGuarded") -> str:
    """A component whose code matches APIS, its retrieval terms."""
    listed = ", ".join(f'"{a}"' for a in apis)
    return (f"import java\nimport semmle.code.java.dataflow.DataFlow\n{comment}\n"
            f"predicate {name}(DataFlow::Node node) {{\n"
            f"  node.asExpr().(MethodCall).getMethod().hasName([{listed}])\n}}\n")


def _case(cid: str, kind: str, expected: bool, family: str | None = None, base: str | None = None,
          status: str = "accepted") -> Case:
    row = {"family": family, "base": base, "label_status": status} if kind == "developmental" else None
    return Case(cid, kind, Path("."), None, ("A.java::m",), (), expected, row)


CASES = [_case("reference-vulnerable", "reference", True), _case("reference-fixed", "reference", False),
         _case("probe-VULN", "probe", True), _case("probe-FIX", "probe", False), _case("probe-T03", "probe", False),
         _case(SAFE, "developmental", False, "T03", "fixed"),
         _case(VULNERABLE, "developmental", True, "T00", "vulnerable")]
REFERENCE = CASES[:2]
# (with the component, with its none() stub) per case: a version that passes the evidence rule.
PASSING = {"reference-vulnerable": (True, True), "reference-fixed": (False, True), "probe-VULN": (True, True),
           "probe-FIX": (False, True), "probe-T03": (False, True), SAFE: (False, True), VULNERABLE: (True, True)}


def _evidence(preds: dict, cases=CASES, version: int = 2) -> list[dict]:
    def rows(i):
        return {c.case_id: {"positive": preds[c.case_id][i], "positive_with_sink": preds[c.case_id][i],
                            "result_key": f"{c.case_id}/{i}"} for c in cases}
    return memory.entries(cases, rows(0), rows(1), version=version, run="e-1")


def _rec(cid: str = "C-0000000a", version: int = 1, method: str = "raw", *, code: str | None = None,
         origin: str = "CVE-2018-1002200", decision: dict | None = None, parent: str | None = None,
         builder: str = "claude-sonnet-5-5", patched=(), **provenance) -> memory.ComponentRecord:
    if decision is None:
        decision = memory.decide_raw(True, [], _evidence(PASSING, REFERENCE, version=1))
    return memory.record(component_id=cid, version=version, method=method, parent=parent,
                         code=code or _code("getCanonicalPath", "startsWith"), origin=origin, builder_model=builder,
                         patched=patched, decision=decision,
                         provenance={"block": "sonnet55", "batch": "p1", "harness": "claude-code",
                                     "reasoning_effort": "medium", **provenance})


def _write(root: Path, rec, tmp: Path, component: str | None = None, others: dict | None = None) -> Path:
    """REC stored with an origin pack whose component is COMPONENT (REC's code by default), and OTHERS' libraries."""
    pack = tmp / "packs" / str(next(FRESH))
    pack.mkdir(parents=True)
    (pack / "qlpack.yml").write_text("name: work\n")
    for name, text in (others or {}).items():
        (pack / name).write_text(text)
    (pack / "ContainmentGuard.qll").write_text(component if component is not None else rec.code)
    (pack / "query.ql").write_text("import ContainmentGuard\nfrom DataFlow::Node n where isContainmentGuarded(n) "
                                   "select n\n")
    return memory.write_version(root, rec, pack / "query.ql")


def _freeze(root: Path, condition: str = "M", *, name: str | None = None, subjects=SUBJECTS) -> memory.Library:
    return memory.freeze_library(root, name=name or f"sonnet55-{condition}-p1", block=BLOCK, condition=condition,
                                 batch="p1", subjects=subjects, rules=("D-034", "D-037", "D-044"),
                                 code_state={"commit": "abc"})


def _events(tmp_path: Path) -> memory.Events:
    return memory.Events(tmp_path / "memory_events.jsonl", {"run_id": "t-1", "unit": "t-1", "task_id": HOLDOUT,
                                                            "condition": "M", "block": "sonnet55", "replicate": 1,
                                                            "library": "D"})


def _logged(events: memory.Events) -> list[dict]:
    return [json.loads(line) for line in events.path.read_text().splitlines()]


def _check(fixed, vulnerable, calls: list | None = None):
    """A fake recognizer: what it finds in a target method of the fixed and of the vulnerable version."""
    def check(rec):
        if calls is not None:
            calls.append(memory.ref(rec))
        return {"fixed": {"positive": fixed, "error_kind": None if fixed is not None else "query_timeout",
                          "result_key": "rk-fixed"},
                "vulnerable": {"positive": vulnerable, "error_kind": None, "result_key": "rk-vulnerable"}}
    return check


# -- store -----------------------------------------------------------------------------------------------------------

def test_versions_are_write_once_with_their_status(tmp_path):   # TEST-01, TEST-09; §2.2
    root = tmp_path / "memory"
    rec = _rec()
    out = _write(root, rec, tmp_path)
    assert sorted(p.name for p in out.iterdir()) == ["ContainmentGuard.qll", "qlpack.yml", "query.ql", "record.json"]
    stored = json.loads((out / "record.json").read_text())
    assert stored["admission_status"] == "raw_admitted" and stored["why"] == []          # written with its decision
    assert memory.load(root, "C-0000000a@v1") == rec
    with pytest.raises(FileExistsError, match="store/C-0000000a/v1"):
        _write(root, rec, tmp_path)                                                       # never rewritten
    rejected = _rec("C-0000000b", decision=memory.decide_raw(False, ["removal check inert"], []))
    _write(root, rejected, tmp_path)
    assert memory.load(root, "C-0000000b@v1").why == ("engineering: removal check inert",)
    with pytest.raises(SchemaError, match="not the record's code"):
        _write(root, _rec("C-0000000c"), tmp_path, component="predicate other() { any() }")
    (out / "ContainmentGuard.qll").write_text("tampered")                                 # the code is checked on load
    with pytest.raises(SchemaError, match="code hash"):
        memory.load(root, "C-0000000a@v1")
    memory.append_build(root, {"method": "raw", "seed_run": "q-1", "version": None, "why": ["no component written"]})
    (row,) = [json.loads(line) for line in (root / "store" / "builds.jsonl").read_text().splitlines()]
    assert row["why"] == ["no component written"] and row["at"]


def test_superseded_is_derived_and_rejected_versions_stay(tmp_path):   # REC-14
    root, cid = tmp_path / "memory", "C-0000000a"
    admitted = memory.decide(_evidence(PASSING))
    rejected = memory.decide(_evidence({**PASSING, "probe-FIX": (None, True)}))
    for rec in (_rec(cid), _rec(cid, 2, "RM", parent=f"{cid}@v1", decision=admitted),
                _rec(cid, 3, "RM", parent=f"{cid}@v1", decision=rejected),
                _rec(cid, 4, "RM", parent=f"{cid}@v1", decision=admitted)):
        _write(root, rec, tmp_path)
    stored = memory.versions(root, cid)
    assert [(r.version, r.admission_status.value) for r in stored] == [
        (1, "raw_admitted"), (2, "evidence_admitted"), (3, "rejected"), (4, "evidence_admitted")]
    assert [memory.superseded(root, r) for r in stored] == [False, True, False, False]   # raw is another method
    assert json.loads((root / "store" / cid / "v2" / "record.json").read_text())["admission_status"] == \
        "evidence_admitted"                                                               # derived, never written
    assert stored[2].why and (root / "store" / cid / "v3" / "ContainmentGuard.qll").exists()


def test_history_follows_the_parent_chain_through_scope_narrowing(tmp_path):   # TEST-03; §2.2
    root, seed = tmp_path / "memory", "q-CVE-2018-1002200-claude-sonnet-5-5-20261112-120000"
    cid, vs_id = memory.component_id(seed, "raw"), memory.component_id(seed, "VS")
    assert cid == memory.component_id(seed, "RM") == memory.component_id(seed, "RM_RANDOM") != vs_id
    v1 = _rec(cid)

    def child(version, parent, preds, code):
        ev = _evidence({**PASSING, **preds}, version=version)
        decision = memory.decide(ev, inherited=memory.inherit(parent, {e["case"]: e["observed"] for e in ev}))
        return _rec(cid, version, "RM", parent=memory.ref(parent), decision=decision, code=code)

    v2 = child(2, v1, {"probe-T03": (True, True)}, _code("getCanonicalPath"))           # misses T03
    v3 = child(3, v2, {"probe-FIX": (True, True)}, _code("normalize"))                  # fixes T03, loses FIX
    v4 = child(4, v3, {}, _code("getCanonicalPath", "normalize"))                       # gets both right
    for rec in (v1, v2, v3, v4):
        _write(root, rec, tmp_path)
    stored = memory.load(root, f"{cid}@v3")
    tags = {(e["case"], e["version"]): e.get("now", "own") for e in stored.contradicting_evidence}
    assert tags == {("probe-FIX", 3): "own", ("probe-T03", 2): False}                   # narrowing erases nothing
    assert v3.exclusions == (FIX_FORM,) and v3.admission_status is AdmissionState.EVIDENCE_ADMITTED
    tags = {(e["case"], e["version"]): e["now"] for e in v4.contradicting_evidence}
    assert tags == {("probe-FIX", 3): False, ("probe-T03", 2): False}
    assert f"earlier counterexamples it now gets right: {FIX_FORM}; {T03_FORM}" in memory.render([v4])
    vs = _rec(vs_id, 1, "VS", decision=memory.decide(_evidence(PASSING, version=1), inherited=memory.inherit(None, {})))
    assert vs.parent is None and vs.contradicting_evidence == () and memory.inherit(None, {"probe-T03": True}) == ()


PROBES_ONLY = ("reference-vulnerable", "reference-fixed", "probe-VULN", "probe-FIX")


@pytest.mark.parametrize("subset, changes, pending, admitted, reason, expect", [
    pytest.param(None, {}, False, True, None, {"scope": (FIX_FORM, T03_FORM, FORMS["developmental", "T03", "fixed"]),
                                               "exclusions": ()}, id="a version that passes"),
    pytest.param(PROBES_ONLY, {"probe-VULN": (True, False), "probe-FIX": (False, False)}, False, False, "evidence: E4",
                 {"scope": ()}, id="the vulnerable probe alone never admits"),
    pytest.param(None, {VULNERABLE: (False, True)}, False, False, "silent: the component suppresses a true alert", {},
                 id="a silenced vulnerable example: suppressed"),
    pytest.param(None, {VULNERABLE: (False, False)}, False, False, "silent: the source query does not reach it", {},
                 id="a silenced vulnerable example: not reached"),
    pytest.param(None, {VULNERABLE: (False, None)}, False, False, "silent: its stub did not run", {},
                 id="a silenced vulnerable example whose stub did not run"),
    pytest.param(None, {"probe-FIX": (None, True), SAFE: (False, None)}, False, False,
                 "E1: an evaluation did not run on ['probe-FIX', 'ZS-1a2b3c4d5e']", {}, id="an error"),
    pytest.param(None, {"reference-fixed": (False, False)}, False, False,
                 "E2: removing the component changes no reference prediction", {}, id="an inert reference removal"),
    pytest.param(PROBES_ONLY, {"probe-VULN": (False, False)}, False, False, "evidence: E4",
                 {"unresolved_assumptions": ("untested beyond the listed forms",
                                             "evidence is whole-program, through its source query",
                                             "the fixed probes do not apply")},
                 id="probes do not count unless the vulnerable probe is flagged"),
    pytest.param(PROBES_ONLY, {}, False, True, None, {"scope": (FIX_FORM,)}, id="probes count when it is flagged"),
    pytest.param(None, {"probe-T03": (True, True)}, False, True, None, {"exclusions": (T03_FORM,)},
                 id="a safe case still flagged is an exclusion"),
    pytest.param(None, {}, True, True, "evidence: provisional: rests on labels not accepted: ['ZS-1a2b3c4d5e', ",
                 {}, id="a label not accepted makes the decision provisional"),
])
def test_evidence_rule(subset, changes, pending, admitted, reason, expect):   # TEST-09, A9; §3.4
    cases = [replace(c, row={**c.row, "label_status": "pending"}) if pending and c.kind == "developmental" else c
             for c in CASES if subset is None or c.case_id in subset]
    fields = memory.decide(_evidence({**PASSING, **changes}, cases))
    assert fields["admission_status"] is (AdmissionState.EVIDENCE_ADMITTED if admitted else AdmissionState.REJECTED)
    assert any(reason in w for w in fields["why"]) if reason else fields["why"] == (), fields["why"]
    for key, value in expect.items():
        assert fields[key] == value, key
    contradicting = [e["case"] for e in fields["contradicting_evidence"]]
    assert contradicting == (["probe-T03"] if "probe-T03" in changes else [VULNERABLE] if VULNERABLE in changes else [])
    if pending:
        assert "rests on labels not accepted" in fields["unresolved_assumptions"]


def test_entries_record_labels_and_never_take_a_final_family():   # §2.4
    fix, safe = (e for e in _evidence(PASSING) if e["case"] in ("probe-FIX", SAFE))
    assert fix == {"case": "probe-FIX", "kind": "probe", "form": "FIX", "base": None, "expected": False,
                   "observed": False, "observed_with_sink": False, "without": True, "load_bearing": True,
                   "host": "origin-integrated", "rule": "patched-method (D-037)", "label_source": "oracle_execution",
                   "label_status": "demonstrated", "version": 2, "run": "e-1", "result_key": "probe-FIX/0",
                   "result_key_without": "probe-FIX/1"}
    assert (safe["label_source"], safe["label_status"], safe["form"], safe["base"]) == (
        "challenge_construction", "accepted", "T03", "fixed")
    with pytest.raises(SchemaError, match="never evidence"):
        memory.entries([_case("ZS-0f0f0f0f0f", "final", True)], {}, {}, version=2, run="e-1")


# -- freezing --------------------------------------------------------------------------------------------------------

def test_freeze_selects_and_refuses(tmp_path):   # A1, A8, REC-16; §4
    root = tmp_path / "memory"
    a, a_vs = memory.component_id("q-a", "raw"), memory.component_id("q-a", "VS")
    b, c, d = (memory.component_id(s, "raw") for s in ("q-b", "q-c", "q-d"))
    admitted = memory.decide(_evidence(PASSING))
    for rec in (_rec(a),
                _rec(a, 2, "RM", parent=f"{a}@v1", decision=admitted, code=_code("normalize"),
                     no_window="no_developmental_cases"),
                _rec(a_vs, 1, "VS", decision=admitted, code=_code("toRealPath")),
                _rec(b, origin="CVE-2018-1002201", decision=memory.decide_raw(False, ["removal check inert"], [])),
                _rec(c, origin="CVE-2022-4244", code=_code("getCanonicalPath", "startsWith", comment="// the same")),
                _rec(d, origin="CVE-2018-1002201", builder="gpt-6.1-sol", block="sol61")):   # another block's
        _write(root, rec, tmp_path)
    low, high = sorted((a, c))
    lib = _freeze(root, "M")
    assert [e["ref"] for e in lib.info["entries"]] == [f"{low}@v1"]                 # raw, admitted, this block's
    assert lib.info["dropped"] == [{"entry": f"{high}@v1", "same_code_as": f"{low}@v1"}]   # the same normalized code
    assert sorted(p.name for p in (lib.path / f"{low}@v1").iterdir()) == ["ContainmentGuard.qll", "record.json"]
    assert lib.records == (memory.load(root, f"{low}@v1"),)
    assert [e["ref"] for e in _freeze(root, "RM").info["entries"]] == [f"{a}@v2"]
    assert [e["ref"] for e in _freeze(root, "VS").info["entries"]] == [f"{a_vs}@v1"]
    assert [e["ref"] for e in _freeze(root, "RM_RANDOM").info["entries"]] == [f"{a}@v2"]   # no selection could run
    index = [json.loads(line) for line in (root / "libraries" / "index.jsonl").read_text().splitlines()]
    assert [(r["name"], r["condition"]) for r in index] == [("sonnet55-M-p1", "M"), ("sonnet55-RM-p1", "RM"),
                                                             ("sonnet55-VS-p1", "VS"),
                                                             ("sonnet55-RM_RANDOM-p1", "RM_RANDOM")]
    with pytest.raises(SchemaError, match="already exists"):
        _freeze(root, "M")

    def refused(name, rec, *, subjects=SUBJECTS, tamper=None):
        store = tmp_path / name / "memory"
        version = _write(store, rec, tmp_path / name)
        if tamper:
            tamper(version)
        with pytest.raises(SchemaError) as e:
            _freeze(store, rec.method if rec.method != "raw" else "M", subjects=subjects)
        return str(e.value)

    shared = {**SUBJECTS, "CVE-2018-1002200": {**SUBJECTS["CVE-2018-1002200"], "related_group": "goomph"}}
    assert "shares its related_group with holdout CVE-2022-26049" in refused("holdout", _rec(), subjects=shared)
    assert "origin CVE-2022-26049 is not a construction subject" in refused("origin", _rec(origin=HOLDOUT))
    assert "built with model claude-opus-5-5, not the block's" in refused("builder", _rec(builder="claude-opus-5-5"))

    def dropped(name, rec, **others):
        """A version that cannot be offered as it is: frozen without it, its reasons kept in LIBRARY.json."""
        store = tmp_path / name / "memory"
        _write(store, rec, tmp_path / name, others=others)
        lib = _freeze(store)
        assert lib.records == () and [d["entry"] for d in lib.info["dropped"]] == [memory.ref(rec)]
        return "; ".join(lib.info["dropped"][0]["why"])

    assert "CVE id 'CVE-2018-1002200'" in dropped("cve", _rec(code=_code("startsWith", comment="// CVE-2018-1002200")))
    assert "repository name 'plexus-archiver'" in dropped("repo", _rec(code=_code("x", comment="// plexus-archiver")))
    assert "hex string" in dropped("hex", _rec(code=_code("startsWith", comment="// 3f9a2c1d5e7b9a0c")))
    named = _code("startsWith") + "Expr patchedTarget(DataFlow::Node node) { result = node.asExpr() }\n"
    assert dropped("name", _rec(code=named)) == "label-bearing name 'patchedTarget'"   # a typed predicate too
    helper = "import java\nimport PathChecks\n" + _code("startsWith").split("\n", 2)[2]
    assert dropped("helper", _rec(code=helper), **{"PathChecks.qll": "predicate checked() { any() }\n"}) == (
        "imports PathChecks, a library of its origin pack that the entry does not carry")   # §2.3: no other component
    local = ("import java\nimport semmle.code.java.dataflow.DataFlow\n\n"
             "predicate isContainmentGuarded(DataFlow::Node node) {\n  exists(\n    Expr sanitizedPath |\n"
             "    sanitizedPath = node.asExpr()\n  )\n}\n")
    assert memory.agent_names(_rec(code=local)) == ["ContainmentGuard.qll", "isContainmentGuarded"]   # a local: none

    def code_tampered(version):
        (version / "ContainmentGuard.qll").write_text("tampered")

    def foreign_kind(version):
        data = json.loads((version / "record.json").read_text())
        data["supporting_evidence"][0]["kind"] = "final"
        (version / "record.json").write_text(json.dumps(data))

    assert "code hash mismatch" in refused("hash", _rec(), tamper=code_tampered)
    assert "evidence of kind ['final']" in refused("kind", _rec(), tamper=foreign_kind)


def test_frozen_library_resists_target_runs(tmp_path):   # TEST-01, A6; §4
    root = tmp_path / "memory"
    _write(root, _rec(), tmp_path)
    lib = _freeze(root, "M")
    events = _events(tmp_path)
    selection = memory.plan(lib, diff=DIFF, target=HOLDOUT, subjects=SUBJECTS, check=_check(True, False),
                            events=events)
    (offered,) = selection.offered
    ws = tmp_path / "work"
    ws.mkdir()
    for name, text in selection.files.items():                  # what the adapter seeds when Phase 3 starts
        (ws / name).write_text(text)
    copy, code_hash = ws / "ContainmentGuard.qll", lib.records[0].code_hash
    assert file_sha256(copy) == code_hash                        # byte-identical to the frozen version
    copy.write_text(copy.read_text() + "// adapted by the agent\n")
    event, after = memory.file_event(copy, code_hash, code_hash)
    events.log(event, {"before": code_hash, "after": after}, component=offered, code_hash=code_hash,
               phase="phase3_iter_1", invocation_id="i-1")
    assert _logged(events)[-1]["event"] == "adapted" and _logged(events)[-1]["seq"] == len(_logged(events))
    assert memory.end_check(lib) is None and memory.load_library(root, "sonnet55-M-p1") == lib   # the library holds
    copy.unlink()
    assert memory.file_event(copy, after, code_hash) == ("deleted", None)
    copy.write_text(selection.files["ContainmentGuard.qll"])
    assert memory.file_event(copy, None, code_hash) == ("restored", code_hash)
    assert memory.file_event(copy, code_hash, code_hash) is None
    (lib.path / offered / "ContainmentGuard.qll").write_text("tampered")   # the library itself changes mid-run
    assert memory.end_check(lib) == {"error_kind": "isolation_violation",
                                     "reason": "library sonnet55-M-p1: its digest changed"}
    with pytest.raises(SchemaError):                             # and no later run starts on it
        memory.load_library(root, "sonnet55-M-p1")


# -- retrieval -------------------------------------------------------------------------------------------------------

DIFF = """\
diff --git a/src/main/java/org/x/Unzip.java b/src/main/java/org/x/Unzip.java
index 1f72a61..ea46a5a 100644
--- a/src/main/java/org/x/Unzip.java
+++ b/src/main/java/org/x/Unzip.java
@@ -308,6 +308,9 @@ protected void extract(File dir, ZipEntry entry)
     File f = new File(dir, entry.getName());
+    // CVE-2018-1002200: check the destination
+    if (!f.getCanonicalPath().startsWith(dir.getCanonicalPath())) {
+        throw new IOException("outside");
+    }
-    write(f);
diff --git a/src/test/java/org/x/UnzipTest.java b/src/test/java/org/x/UnzipTest.java
index 3333333..4444444 100644
--- a/src/test/java/org/x/UnzipTest.java
+++ b/src/test/java/org/x/UnzipTest.java
@@ -1,3 +1,4 @@
+    void check() { toRealPath(); normalize(); }
"""


def _library(*records) -> memory.Library:
    return memory.Library(Path("/nonexistent"), "D", {}, tuple(records))


def test_retrieval_is_deterministic_with_a_stable_tie_break_and_at_most_two():   # TEST-07; §5
    records = [_rec("C-0000000c", origin="CVE-2018-1002200"),
               _rec("C-0000000a", origin="CVE-2018-1002201",
                    code=_code("getCanonicalPath", "startsWith", "toRealPath")),
               _rec("C-0000000b", origin="CVE-2022-4244", code=_code("startsWith", "getCanonicalPath")),
               _rec("C-0000000d", origin="CVE-2018-1002202", code=_code("normalize", "getAbsolutePath"))]
    found = memory.retrieve(records, DIFF, HOLDOUT, SUBJECTS)
    assert [(r["component"], r["score"]) for r in found["ranking"]] == [
        ("C-0000000a@v1", 2), ("C-0000000b@v1", 2), ("C-0000000c@v1", 2), ("C-0000000d@v1", 0)]
    assert found["retrieved"] == ["C-0000000a@v1", "C-0000000b@v1"]       # ties by id; 0 is never retrieved
    assert found["ranking"][0]["matched"] == ["getCanonicalPath", "startsWith"]   # test files never count
    rng = random.Random(0)
    for _ in range(5):                                                   # input order never matters
        rng.shuffle(records)
        assert memory.retrieve(records, DIFF, HOLDOUT, SUBJECTS) == found
    assert memory.retrieve(records, DIFF, HOLDOUT, SUBJECTS, top=1)["retrieved"] == ["C-0000000a@v1"]


def test_retrieval_ignores_ids_hashes_paths_and_lines():   # A5; §5
    perturbed = (DIFF.replace("CVE-2018-1002200", "CVE-2023-37460").replace("1f72a61..ea46a5a", "9675880..bd462d9")
                 .replace("@@ -308,6 +308,9 @@ protected void extract(File dir, ZipEntry entry)",
                          "@@ -12,6 +12,9 @@ void toRealPath(Path normalize)")
                 .replace("org/x/Unzip.java", "org/normalize/getAbsolutePath/Extractor.java"))
    assert perturbed != DIFF and memory.diff_terms(perturbed) == memory.diff_terms(DIFF)
    assert not {"toRealPath", "normalize", "getAbsolutePath", "ea46a5a", "Unzip", "test"} & memory.diff_terms(perturbed)
    records = [_rec("C-0000000a"), _rec("C-0000000b", origin="CVE-2018-1002201", code=_code("toRealPath")),
               _rec("C-0000000c", origin="CVE-2022-4244", code=_code("normalize", "getAbsolutePath"))]
    found, again = (memory.retrieve(records, d, HOLDOUT, SUBJECTS) for d in (DIFF, perturbed))
    assert again["ranking"] == found["ranking"] and again["retrieved"] == found["retrieved"] == ["C-0000000a@v1"]


def test_origin_patched_names_never_score():   # A5; §5
    code = _code("extractFile", "AbstractUnArchiver", "getCanonicalPath")
    patched = ["src/main/java/org/codehaus/plexus/archiver/AbstractUnArchiver.java::extractFile"]
    assert memory.api_terms(code, patched) == ("getCanonicalPath",)
    assert memory.api_terms(code, ["src/main/java/org/codehaus/plexus/util/Expand.java::Expand.extractFile"]) == (
        "AbstractUnArchiver", "getCanonicalPath")
    diff = DIFF.replace("write(f);", "extractFile(f); new AbstractUnArchiver();")
    assert {"extractFile", "AbstractUnArchiver"} <= memory.diff_terms(diff)
    found = memory.retrieve([_rec(code=code, patched=patched)], diff, HOLDOUT, SUBJECTS)
    assert found["ranking"] == [{"component": "C-0000000a@v1", "score": 1, "matched": ["getCanonicalPath"]}]


def test_retrieval_excludes_group_origins():   # A2; §5, §13
    records = [_rec("C-0000000a", origin="CVE-2018-1002200"), _rec("C-0000000b", origin="CVE-2018-1002201"),
               _rec("C-0000000c", origin="CVE-2022-4244"), _rec("C-0000000d", origin="CVE-2018-1002202")]
    found = memory.retrieve(records, DIFF, "CVE-2018-1002200", SUBJECTS)        # leave-group-out: nothing is left
    assert found["retrieved"] == [] and found["exclusions"] == [
        {"component": "C-0000000a@v1", "shared": [{"origin": "CVE-2018-1002200", "group": "origin_group"},
                                                  {"origin": "CVE-2018-1002200", "group": "related_group"}]},
        {"component": "C-0000000b@v1", "shared": [{"origin": "CVE-2018-1002201", "group": "origin_group"}]},
        {"component": "C-0000000c@v1", "shared": [{"origin": "CVE-2022-4244", "group": "related_group"}]},
        {"component": "C-0000000d@v1", "shared": [{"origin": "CVE-2018-1002202", "group": "origin_group"}]}]
    fallback = memory.retrieve(records, DIFF, "CVE-2018-1002200", SUBJECTS, groups=("related_group",))
    assert fallback["retrieved"] == ["C-0000000b@v1", "C-0000000d@v1"]          # never its own or a related project
    assert [e["component"] for e in fallback["exclusions"]] == ["C-0000000a@v1", "C-0000000c@v1"]
    other = replace(_rec("C-0000000e", origin="CVE-2018-1002201"), mechanism="java_cwe_078_command_injection")
    assert memory.retrieve([other], DIFF, HOLDOUT, SUBJECTS)["ranking"] == []    # incompatible: never ranked


# -- applicability, offers and the section --------------------------------------------------------------------

@pytest.mark.parametrize("fixed, vulnerable, expected", [
    (True, False, Applicability.SUPPORTED),
    (False, False, Applicability.UNSUPPORTED),       # it does not recognize this target's protection
    (True, True, Applicability.UNSUPPORTED),         # it would treat code before the fix as protected
    (False, True, Applicability.UNSUPPORTED),
    (None, True, Applicability.UNSUPPORTED),
    (None, False, Applicability.UNKNOWN),            # a check did not run, or no target method is present
    (True, None, Applicability.UNKNOWN),
    (None, None, Applicability.UNKNOWN),
])
def test_applicability_verdicts(fixed, vulnerable, expected):   # TEST-08; §6
    assert memory.verdict(fixed, vulnerable)[0] is expected


@pytest.mark.parametrize("fixed, vulnerable, diff, reason", [
    (None, False, DIFF, "unknown"),
    (True, True, DIFF, "none supported"),
    (False, False, DIFF, "none supported"),
    (True, False, DIFF.replace("startsWith", "equals").replace("getCanonicalPath", "getPath"), "none retrieved"),
])
def test_unknown_or_unsupported_is_never_offered_and_falls_back(tmp_path, fixed, vulnerable, diff, reason):   # TEST-08
    events, calls = _events(tmp_path), []
    selection = memory.plan(_library(_rec()), diff=diff, target=HOLDOUT, subjects=SUBJECTS,
                            check=_check(fixed, vulnerable, calls), events=events)
    assert (selection.files, selection.section, selection.offered) == ({}, "", ())
    prompt = "# Phase 3\n\n## Task\nwrite a query\n\n## CRITICAL: STOP EXECUTION IMMEDIATELY\nstop\n"
    assert memory.with_section(prompt, selection.section) == prompt              # the prompts are Q's
    logged = _logged(events)
    assert [e["event"] for e in logged] == ["retrieval", *(["applicability"] if calls else []), "fallback"]
    assert logged[-1]["detail"] == {"reason": reason} and calls == ([] if reason == "none retrieved" else
                                                                   ["C-0000000a@v1"])
    assert logged[0]["detail"]["library"] == "D" and selection.retrieval_snapshot


def test_one_offer_per_interface(tmp_path):   # TEST-08; §6, §7.3
    top, second = _rec("C-0000000a"), _rec("C-0000000b", origin="CVE-2018-1002201", code=_code("startsWith"))
    packs = {}

    def check(rec):                                              # as memory_run's check builds its recognizer pack
        query = memory.check_pack(rec, tmp_path / "check" / memory.ref(rec))
        packs[memory.ref(rec)] = query.parent
        return _check(True, False)(rec)

    events = _events(tmp_path)
    selection = memory.plan(_library(second, top), diff=DIFF, target=HOLDOUT, subjects=SUBJECTS, check=check,
                            events=events)
    assert selection.offered == ("C-0000000a@v1",) and selection.files == {"ContainmentGuard.qll": top.code}
    assert top.code.rstrip("\n") in selection.section and second.code.rstrip("\n") not in selection.section
    logged = {(e["event"], e["component"]): e["detail"] for e in _logged(events)}
    assert logged["not_offered", "C-0000000b@v1"] == {"reason": "one offer per interface"}
    assert logged["offered", "C-0000000a@v1"] == {"file": "ContainmentGuard.qll",
                                                  "tokens": memory.tokens(selection.section)}
    assert logged["applicability", "C-0000000b@v1"]["verdict"] == "supported"
    pack = packs["C-0000000b@v1"]
    assert sorted(p.name for p in pack.iterdir()) == ["ContainmentGuard.qll", "qlpack.yml", "recognize.ql"]
    assert (pack / "ContainmentGuard.qll").read_text() == second.code
    assert (pack / "recognize.ql").read_text() == memory.RECOGNIZE


def test_section_fits_the_budget_by_dropping_the_lower_rank(tmp_path):   # TEST-07; §7.3
    top = _rec("C-0000000a")
    other = replace(_rec("C-0000000b", origin="CVE-2018-1002201"), module="OtherGuard",
                    interface="predicate isOtherGuarded(DataFlow::Node node)")       # a second interface
    both, one = memory.render([top, other]), memory.render([top])
    assert memory.tokens(both) > memory.tokens(one) and memory.tokens("abcd") == 2 and memory.tokens("é") == 1
    events = _events(tmp_path)
    selection = memory.plan(_library(top, other), diff=DIFF, target=HOLDOUT, subjects=SUBJECTS,
                            check=_check(True, False), events=events, budget=memory.tokens(one))
    assert selection.offered == ("C-0000000a@v1",) and selection.section == one
    assert {(e["event"], e["component"]): e["detail"] for e in _logged(events)}["not_offered", "C-0000000b@v1"] == \
        {"reason": "budget"}
    events = _events(tmp_path / "small")
    selection = memory.plan(_library(top, other), diff=DIFF, target=HOLDOUT, subjects=SUBJECTS,
                            check=_check(True, False), events=events, budget=memory.tokens(one) - 1)
    assert selection.offered == () and selection.section == "" and selection.files == {}
    assert [(e["event"], e["detail"]["reason"]) for e in _logged(events) if e["event"] in ("not_offered", "fallback")] \
        == [("not_offered", "budget"), ("not_offered", "budget"), ("fallback", "over budget")]


def test_card_names_no_id_cve_family_repository_or_score():   # REC-16; §7.2
    cid = memory.component_id("q-CVE-2018-1002200-claude-sonnet-5-5-20261112-120000", "RM")
    earlier = {**_evidence({**PASSING, "probe-FIX": (True, True)}, version=1)[3], "now": False}
    rec = _rec(cid, 2, "RM", parent=f"{cid}@v1", decision=memory.decide(
        _evidence({**PASSING, "probe-T03": (True, True)}), inherited=(earlier,)))
    section = memory.render([rec])
    card = section[section.index("- Defines"):]
    for needle in (cid, "@v", "ZS-", "probe", "reference", "CVE", "T03", "T00", "VULN", "FIX", "plexus", "sonnet",
                   "claude", "score", "accepted", "demonstrated", "label_status", "e-1", "result_key", "verified",
                   "308"):
        assert needle not in card, needle
    assert memory.card_problems(section, memory.agent_names(rec),
                                ["codehaus-plexus/plexus-archiver", "plexus-archiver"]) == []
    assert "It was also tested on 5 labelled programs (finite tests, not a proof):" in card
    assert f"  - recognized as protected: {FIX_FORM}; {FORMS['developmental', 'T03', 'fixed']}" in card
    assert f"  - flagged as unprotected: {VULN_FORM}; {FORMS['developmental', 'T00', 'vulnerable']}" in card
    assert f"  - not recognized: {T03_FORM}" in card and f"now gets right: {FIX_FORM}" in card
    raw = memory.render([_rec()])
    assert "It was also tested" not in raw and "- Untested: every form of protection other than" in raw   # M: no tests
    leaks = memory.card_problems("CVE-2018-1002200 ZS-1a2b3c4d5e C-3f9a2c1d T03 0123456789abcdef zip4j",
                                 ["safe_case.qll", "ContainmentGuard.qll"], ["srikanth-lingala/zip4j", "zip4j"])
    assert {p.split(" '")[0] for p in leaks} == {"label-bearing name", "CVE id", "challenge id", "component id",
                                                 "family code", "hex string", "repository name"}


def test_memory_window_prompts_name_the_words_freezing_drops():   # §4: a leaking name drops the version
    for name in ("extract", "alternatives", "refine"):
        text = " ".join((memory.PROMPTS / f"{name}.md").read_text().split())
        listed = re.search(r"Use none of these words in a name, alone or as part of one: ([^.]+)\.", text).group(1)
        assert set(listed.split(", ")) == LABEL_TOKENS, name


# -- the prompt transform on upstream's own builders -----------------------------------------------------------

TASK = SimpleNamespace(cve_id="CVE-2018-1002200", working_dir="/data/runs/t-1/work", ast_cache="ast_cache")


@pytest.mark.parametrize("cli, build, run_starts", [
    ("claude", lambda m: m.phase3_full(TASK, use_cache=True, collection_name="cve_analysis_t1"),
     "## CRITICAL: MANDATORY Write Tool Usage\n"),
    ("claude", lambda m: m.refinement_full(TASK, "## Feedback\nno alert", 2, "cve_analysis_t1"),
     "## CRITICAL: STOP EXECUTION IMMEDIATELY\n"),
    ("codex", lambda m: m.phase3_full(TASK, True, "cve_analysis_t1"), "## CRITICAL: STOP EXECUTION IMMEDIATELY \n"),
    ("codex", lambda m: m.refinement_full(TASK, "## Feedback\nno alert", 2, "cve_analysis_t1"),
     "## CRITICAL: STOP EXECUTION IMMEDIATELY \n"),
], ids=["claude initial", "claude refinement", "codex initial", "codex refinement"])
def test_prompt_transform_on_all_four_upstream_builders(upstream_prompts, cli, build, run_starts):   # A3; §7.1
    prompt, section = build(upstream_prompts[cli]), memory.render([_rec()])
    assert memory.with_section(prompt, "") == prompt                     # fallback: byte-identical to Q's
    out = memory.with_section(prompt, section)
    assert memory.without_section(out, section) == prompt                # minus the section: the builder's output
    before, after = out.split(section)
    assert after.startswith("\n\n" + run_starts)                         # the section opens the trailing run ...
    assert all(h.startswith("## CRITICAL:") for h in after.splitlines() if h.startswith("## "))
    assert not [h for h in before.splitlines() if h.startswith("## ")][-1].startswith("## CRITICAL:")   # ... whole
    assert out.splitlines()[0] == prompt.splitlines()[0]                 # and is never the first line


# -- actual use ------------------------------------------------------------------------------------------------------

def test_use_states_and_removal(tmp_path):   # TEST-02, A4; §8.2
    code = _code("getCanonicalPath")
    code_hash = hashlib.sha256(code.encode()).hexdigest()
    imports = "import java\nimport ContainmentGuard\nfrom DataFlow::Node n where isContainmentGuarded(n) select n\n"
    inlined = ("import java\nimport semmle.code.java.dataflow.DataFlow\n" + code.split("\n", 3)[3]
               + "from DataFlow::Node n where not isContainmentGuarded(n) select n\n")
    after = {"reference-vulnerable": True, "reference-fixed": False}

    def final(name, files):
        pack = tmp_path / name
        pack.mkdir()
        (pack / "qlpack.yml").write_text("name: work\n")
        for f, text in files.items():
            (pack / f).write_text(text)
        return pack / "query.ql"

    def removal(query, stubbed, after=after):
        def predict(q, case):
            stub = any("{ none() }" in f.read_text() for f in q.parent.glob("*.ql*"))
            flagged = (stubbed if stub else after)[case.case_id]
            return flagged, flagged
        return components.removal(query, tmp_path / "removed" / str(next(FRESH)), REFERENCE, predict, after)

    assert memory.use_state(None, code_hash) == "no_artifact"
    plain = final("plain", {"query.ql": "import java\nselect 1\n", "ContainmentGuard.qll": code})
    assert memory.use_state(plain, code_hash) == "not_imported"           # the seeded file alone is not use
    assert memory.use_state(final("adapted", {"query.ql": imports, "ContainmentGuard.qll": code + "// edited\n"}),
                            code_hash) == "adapted"                                  # detected by its hash
    used = final("imported", {"query.ql": imports, "ContainmentGuard.qll": code})
    assert memory.use_state(used, code_hash) == "imported"
    unused = removal(used, after)                                                    # an unused import is not reuse
    assert (unused["result"], unused["changes"]) == ("inert", [])
    moved = removal(used, {"reference-vulnerable": True, "reference-fixed": True})
    assert (moved["result"], moved["changes"]) == ("used", ["reference-fixed"])
    stub_pack = Path(moved["pack"])
    assert "{ none() }" in (stub_pack / "ContainmentGuard.qll").read_text()
    assert (stub_pack / "query.ql").read_text() == imports                          # stubbed where it is defined
    inline = final("inlined", {"query.ql": inlined, "ContainmentGuard.qll": code})
    assert memory.use_state(inline, code_hash) == "inlined"
    stubbed = removal(inline, {"reference-vulnerable": True, "reference-fixed": True})
    text = (Path(stubbed["pack"]) / "query.ql").read_text()
    assert stubbed["result"] == "used" and "{ none() }" in text and "predicate isContainmentGuardedRemoved(" in text
    partial = removal(used, {"reference-vulnerable": False, "reference-fixed": False},
                      after={"reference-vulnerable": None, "reference-fixed": False})
    assert (partial["result"], partial["changes"], partial["not_run"]) == (        # the original did not run on
        "inconclusive", [], ["reference-vulnerable"])                              # one case (review S5-007)
    mixed = removal(used, {"reference-vulnerable": True, "reference-fixed": True},
                    after={"reference-vulnerable": None, "reference-fixed": False})
    assert (mixed["result"], mixed["changes"]) == ("inconclusive", ["reference-fixed"])   # a change seen: partial
    failed = removal(used, {"reference-vulnerable": None, "reference-fixed": True})
    assert (failed["result"], failed["not_run"]) == ("inconclusive", ["reference-vulnerable"])
    assert removal(final("none", {"query.ql": "import java\nselect 1\n"}), after)["result"] == "inconclusive"
    assert memory.use_state(final("bare", {"query.ql": "import java\nselect 1\n"}), code_hash) == "not_imported"
