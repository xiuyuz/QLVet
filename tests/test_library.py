"""Stage 6's library (lwt.library): the entry's form, admission (A1-A4), the draft-and-repair loop, the records of an
attempt, a library fit and its report, and the scratch control, with fake windows, a fake host and fake CodeQL."""

from __future__ import annotations

import inspect
import json
from functools import partial
from pathlib import Path
from types import SimpleNamespace

import pytest

from lwt import contrast as C
from lwt import library as L
from lwt.config import REPO_ROOT, LwtPaths
from lwt.protection import install
from lwt.refine_run import Case

CVE = "CVE-2018-1002200"
ENTRY = ("import java\nimport semmle.code.java.dataflow.DataFlow\n\n// {tag}\n"
         "predicate recognizes(Expr c, Expr v, DataFlow::Node node) {{ c = v and node.asExpr() = v }}\n\n"
         "predicate prerequisites(Expr c, Expr v, DataFlow::Node node) {{ any() }}\n")


def entry(tag: str) -> str:
    return ENTRY.format(tag=tag)


# -- a toy fixture: its forms, and which lines a rule alerts on ----------------------------------------------------

def manifest() -> dict:
    def form(kind, n, label, sinks, applicable=True, helper=False):
        files = [f"Case{n:02d}.java", *([f"Case{n:02d}Helper.java"] if helper else [])]
        return {"kind": kind, "applicable": applicable, "why": "w", "case": f"Case{n:02d}", "label": label,
                "file": f"Case{n:02d}.java", "files": files, "method": "extract", "source": "name",
                "sinks": [{"line": line, "column": 9, "end_column": 14, "operand": "x", "must_alert": must}
                          for line, must in sinks]}
    return {"forms": [form("BASE_FIXED", 1, "safe", [(9, False)]),
                      form("HELPER_BOOL", 3, "safe", [(9, False)], helper=True),
                      form("BASE_VULN", 5, "vulnerable", [(7, True)]),
                      form("WRONG_VALUE", 6, "vulnerable", [(9, True)]),
                      form("MISSING_PRECOND", 9, "vulnerable", [(8, True)], applicable=False),
                      form("TWO_SINKS", 10, "two_sinks", [(5, True), (10, False)]),
                      form("HELPER_BOOL_IGNORED", 11, "vulnerable", [(8, True)], helper=True)],
            "pairs": [{"safe": "BASE_FIXED", "broken": "BASE_VULN"}, {"safe": "BASE_FIXED", "broken": "WRONG_VALUE"},
                      {"safe": "HELPER_BOOL", "broken": "HELPER_BOOL_IGNORED"}]}


MUST = [("Case05.java", 7, 9, 14), ("Case06.java", 9, 9, 14), ("Case10.java", 5, 9, 14), ("Case11.java", 8, 9, 14)]


def alerts_for(slot: str) -> list[tuple[str, int, int, int]]:
    """The fake host's verdicts: the built-in rule misses the boolean helper; tag v0 also misses the wrong value;
    tag v1 (and any other entry) is right everywhere; tag WIDE silences everything."""
    if "WIDE" in slot:
        return []
    if "PathInjectionSanitizer" in slot:
        return [*MUST, ("Case03.java", 9, 9, 14)]
    if "// COND" in slot and "E1::prerequisites" not in slot:      # without its prerequisites it misses the wrong value
        return [m for m in MUST if m[:2] != ("Case06.java", 9)]
    if "// v0" in slot:
        return [m for m in MUST if m[:2] != ("Case06.java", 9)] + [("Case03.java", 9, 9, 14)]
    return list(MUST)


class FakeHost:
    def __init__(self, runner, lift_dir: Path, query: Path, dropped=()):
        self.query, self.src = query, lift_dir / "contrast" / "src"
        self.manifest, self.dropped = L.effective_manifest(manifest(), dropped), dropped
        self.src.mkdir(parents=True, exist_ok=True)
        for f in self.manifest["forms"]:
            for name in f["files"]:
                (self.src / name).write_text(f"class {name[:-5]} {{}}\n")
        self.scored: list[str] = []

    def score(self, slot: str, out: Path) -> dict:
        self.scored.append(slot)
        installed = install(self.query, slot, out / "installed")
        if "BROKEN" in slot:
            return {"error_kind": "compile", "why": "query compile failed (rc=2); see /nowhere/compile.log",
                    "installed": str(installed)}
        return {"error_kind": None, **C.grade(self.manifest, alerts_for(slot)), "installed": str(installed)}

    def describe(self, out: Path) -> dict:
        return L.read_description(["operation|Files|write|Path", "check|File|getCanonicalPath",
                                   "check|String|startsWith"])


def predict(query: Path, case: Case):
    """QLCoder's rule on the fake reference pair: the slot stubbed to none() reports the fixed version too; a WIDE
    entry silences the vulnerable one."""
    slot = (query.parent / "ContainmentGuard.qll").read_text()
    if case.expected:
        return "WIDE" not in slot, None
    return "{ none() }" in slot, None


class FakeTarget:
    def __init__(self, seed_run, run_id, *, stage, condition, public_only, seed_query=None, require_accepted=True,
                 retrieval=True, paths, windows):
        assert public_only and condition == "S6" and stage in (L.STAGE, L.SCRATCH_STAGE)
        assert retrieval is False                        # every Stage 6 window: the CodeQL server only (S6-L01)
        self.seed_run, self.run_id, self.windows = seed_run, run_id, windows
        self.cve, self.harness, self.model = CVE, "claude-code", "claude-sonnet-5-5"
        self.run_dir = paths.runs / run_id
        self.ws, self.out = self.run_dir / "work", self.run_dir / "out"
        self.ws.mkdir(parents=True)
        pack = self.out / "seed-source"
        pack.mkdir(parents=True)
        (pack / "qlpack.yml").write_text("name: t/q\nversion: 0.0.1\n")
        (pack / "ContainmentGuard.qll").write_text("predicate isContainmentGuarded(DataFlow::Node node) { any() }\n")
        (pack / "query.ql").write_text("import ContainmentGuard\nselect 1\n")
        self.seed, self.seed_query = pack / "query.ql", str(seed_query or "seed.ql")
        self.fill = {"repository": "org/repo", "cve": CVE, "target": "m in A.java"}
        self.reference = [Case(f"reference-{v}", "reference", paths.data, None, ("A.java::m",), (), v == "vulnerable")
                          for v in ("vulnerable", "fixed")]
        self.runner, self.invocations, self.evaluations = None, [], []
        self.code, self.diff = {"commit": "abc"}, {"path": "fix.cve.diff", "sha256": "d"}
        self.pins = {"claude-code": SimpleNamespace(version="2.1.322")}
        self.prompts: dict[str, str] = {}

    def ask(self, phase, prompt):
        self.invocations.append({"phase": phase})
        self.prompts[phase] = prompt
        self.windows(self, phase, prompt)

    def predict(self, query, case):
        return predict(query, case)


def fake_factor(t, ask) -> dict:
    pack = t.out / "factored"
    pack.mkdir(parents=True)
    (pack / "qlpack.yml").write_text("name: t/q\nversion: 0.0.1\n")
    (pack / "ContainmentGuard.qll").write_text("predicate isContainmentGuarded(DataFlow::Node node) { FACTORED }\n")
    (pack / "query.ql").write_text("import ContainmentGuard\nselect 1\n")
    return {"accepted": True, "why": [], "factored": str(pack / "query.ql"), "diff": "d", "operator_checked": False}


def fake_placer(paths, cve):
    """The operation check, faked: the fixture writes with Files.write(Path), found in the fix method."""
    def place(rec):
        return {**rec, "fixture_operation": L.read_description(["operation|Files|write|Path", "check|File|getCanonicalPath",
                                                                "check|String|startsWith"]),
                "operation_check": L.read_verification([("Files|write|Path|fix|outside|checked|file",
                                                         "src/main/java/org/A.java", 12)]), "operation_rule": "flow"}
    return place


def usable(cve, lift_run, *, paths):
    (paths.runs / lift_run).mkdir(parents=True)
    return {"lift_run": lift_run, "fixture": "f", "fixture_sha256": "fx", "usable": True, "stage": None, "why": None,
            "manifest": "m", "manifest_sha256": "ms", "grounded": True, "host_query_sha256": "hq", "db_key": "db",
            "pairs": manifest()["pairs"]}


def windows(*versions: str | None):
    """Agent windows that write the given entry versions in turn (None: write nothing)."""
    queue = list(versions)

    def window(t, phase, prompt):
        code = queue.pop(0)
        if code is not None:
            (t.ws / "entry.qll").write_text(code)
            (t.ws / "conditions.txt").write_text(f"conditions after {phase}")
    return window


def build(tmp_path, *versions, prepare=usable, batch="dev", cve=CVE):
    paths = LwtPaths(repo=REPO_ROOT, data=tmp_path)
    hosts = []

    def make_host(runner, lift_dir, query, dropped=()):
        hosts.append(FakeHost(runner, lift_dir, query, dropped))
        return hosts[-1]
    targets = []

    def make_target(*a, **kw):
        targets.append(FakeTarget(*a, **kw, paths=paths, windows=windows(*versions)))
        return targets[-1]
    s = L.build_entry(cve, 1, paths=paths, batch=batch, make_target=make_target, prepare=prepare,
                      make_host=make_host, factor_step=fake_factor, make_place=fake_placer)
    return s, paths, targets, hosts


# -- the entry's form -----------------------------------------------------------------------------------------------

def test_an_entry_defines_both_predicates_no_slot_and_imports_only_codeql_libraries():
    assert L.entry_problems(entry("ok")) == []
    narrow = entry("ok").replace("predicate recognizes(Expr c", "predicate recognizes(MethodCall c")
    assert L.entry_problems(narrow) == []                       # a narrower parameter type still compiles
    commented = entry("isContainmentGuarded in a comment and semmle.code.java.security in a \"string\"")
    assert L.entry_problems(commented) == []
    problems = L.entry_problems("import java\nimport semmle.code.java.security.PathSanitizer\nimport Helpers\n"
                                "predicate recognizes(Expr c, Expr v, DataFlow::Node node) { any() }\n"
                                "predicate isContainmentGuarded(DataFlow::Node node) { any() }\n")
    assert any("prerequisites" in p for p in problems) and any("isContainmentGuarded" in p for p in problems)
    assert any("semmle.code.java.security.PathSanitizer" in p for p in problems)
    assert any("`Helpers`" in p for p in problems)


def test_the_builtin_slot_is_codeqls_rule_and_the_prompts_name_no_bug_type():
    assert "node instanceof PathInjectionSanitizer" in L.BUILTIN_SLOT and "import semmle.code.java.security" in L.BUILTIN_SLOT
    for prompt in (L.ENTRY_PROMPT, L.REPAIR_PROMPT):
        text = prompt.read_text().lower()
        for word in ("cwe", "travers", "path", "zip", "slip", "canonical", "vulnerab", "label", "safe"):
            assert word not in text, (prompt.name, word)
    filled = L.ENTRY_PROMPT.read_text().format(cve="CVE-1", repository="o/r")
    assert "predicate recognizes(Expr c, Expr v, DataFlow::Node node) { ... }" in filled and "{{" not in filled
    filled = L.REPAIR_PROMPT.read_text().format(cve="CVE-1", repository="o/r", feedback="FEEDBACK")
    assert "FEEDBACK" in filled and "{{" not in filled


def test_the_operation_and_the_checks_calls_are_read_from_base_fixed():
    from test_contrast import FIXTURE       # the contrast tests' fixture: check markers on lines 14 and 20, operation 21
    m = {"forms": [{"kind": "BASE_FIXED", "case": "Case01", "file": "Case01.java", "files": ["Case01.java"],
                    "method": "extract", "source": "entryName", "applicable": True,
                    "sinks": [{"line": 21, "column": 41, "end_column": 42, "operand": "f", "must_alert": False}]}]}
    ql = L.describe_ql(m, FIXTURE)
    assert ('l.getFile().getBaseName() = "Case01.java" and\n    l.getStartLine() = 21 and\n    '
            'l.getStartColumn() = 41 and\n    l.getEndColumn() + 1 = 42 and') in ql
    assert "c.getLocation().getStartLine() in [15 .. 19]" in ql and "arg = c.getAnArgument()" in ql
    d = L.read_description(["check|String|startsWith", "operation|FileOutputStream|<init>|File",
                            "check|File|getCanonicalPath", "check|String|startsWith"])
    assert d["operation"] == {"type": "FileOutputStream", "member": "<init>", "operand": "File"} and d["why"] is None
    assert d["check_calls"] == [{"type": "File", "member": "getCanonicalPath"}, {"type": "String", "member": "startsWith"}]
    two = L.read_description(["operation|Files|copy|Path", "operation|Files|copy|InputStream"])
    assert two["operation"] == {"type": "Files", "member": "copy", "operand": "InputStream"} and "2 operations" in two["why"]


# -- admission ------------------------------------------------------------------------------------------------------

def test_a2_a3_a4_from_the_host_rows():
    m = manifest()
    builtin = {"error_kind": None, **C.grade(m, alerts_for("PathInjectionSanitizer"))}
    right = {"error_kind": None, **C.grade(m, alerts_for("// v1"))}
    c = L.criteria(right, builtin)
    assert all(c[k]["ok"] for k in ("A2", "A3", "A4"))
    assert c["A4"]["pairs_over_builtin"] == 1 and c["A4"]["pairs_beyond"] == ["HELPER_BOOL/HELPER_BOOL_IGNORED"]
    c = L.criteria(right, right)                               # no more pairs than the built-in rule: A4 fails
    assert c["A2"]["ok"] and c["A3"]["ok"] and not c["A4"]["ok"] and "not one more" in c["A4"]["why"][0]
    wrong = {"error_kind": None, **C.grade(m, alerts_for("// v0"))}
    c = L.criteria(wrong, builtin)
    assert c["A2"]["why"] == ["no alert where one is expected: ['WRONG_VALUE line 9']"]
    assert c["A3"]["why"] == ["an alert where none is expected: ['HELPER_BOOL line 9']"]
    assert not c["A4"]["ok"] and "WRONG_VALUE line 9" in c["A4"]["why"][-1]       # newly missed: the built-in catches it
    two = {"error_kind": None, **C.grade(m, [*MUST, ("Case10.java", 10, 9, 14)])}   # TWO_SINKS's checked use alerts
    assert L.criteria(two, builtin)["A3"]["why"] == ["an alert where none is expected: ['TWO_SINKS line 10']"]
    quiet_copy = {"error_kind": None, **C.grade(m, [x for x in MUST if x[:2] != ("Case10.java", 5)])}
    assert "TWO_SINKS line 5" in L.criteria(quiet_copy, builtin)["A2"]["why"][0]
    errored = L.criteria({"error_kind": "compile"}, builtin)
    assert not any(errored[k]["ok"] for k in ("A2", "A3", "A4"))
    assert not L.criteria(right, {"error_kind": "compile"})["A4"]["ok"]               # unknown is never a pass


def test_a1_needs_the_pair_separated_and_the_slot_load_bearing(tmp_path):
    pack = tmp_path / "pack"
    pack.mkdir()
    (pack / "qlpack.yml").write_text("name: t/q\nversion: 0.0.1\n")
    (pack / "query.ql").write_text("import ContainmentGuard\nselect 1\n")
    ref = [Case(f"reference-{v}", "reference", tmp_path, None, ("A.java::m",), (), v == "vulnerable")
           for v in ("vulnerable", "fixed")]
    (pack / "ContainmentGuard.qll").write_text("predicate isContainmentGuarded(DataFlow::Node node) { any() }\n")
    a1 = L.a1_check(pack / "query.ql", ref, predict, tmp_path / "removed")
    assert a1["ok"] and a1["removal"]["result"] == "used" and a1["removal"]["changes"] == ["reference-fixed"]
    (pack / "ContainmentGuard.qll").write_text("predicate isContainmentGuarded(DataFlow::Node node) { any() } // WIDE\n")
    a1 = L.a1_check(pack / "query.ql", ref, predict, tmp_path / "removed2")
    assert not a1["ok"] and "not separated" in a1["why"][0]
    a1 = L.a1_check(pack / "query.ql", ref, lambda q, c: (None, None), tmp_path / "removed3")
    assert not a1["ok"] and len(a1["why"]) == 2                   # an evaluation that did not run is no evidence


# -- the draft and its repairs --------------------------------------------------------------------------------------

def test_repairs_show_only_the_failing_applicable_forms_and_stop_when_every_form_is_right(tmp_path):
    s, paths, (t,), (host,) = build(tmp_path, entry("v0"), entry("v1"))
    assert [i["phase"] for i in t.invocations] == ["write_entry", "repair_entry_1"]
    repair = t.prompts["repair_entry_1"]
    assert "Form WRONG_VALUE: `examples/WRONG_VALUE/Case06.java`" in repair
    assert "Line 9: expected an alert; the rule gives no alert." in repair
    assert ("Form HELPER_BOOL: `examples/HELPER_BOOL/Case03.java` (with `examples/HELPER_BOOL/Case03Helper.java`)"
            in repair and "Line 9: expected no alert; the rule gives an alert." in repair)
    for other in ("BASE_FIXED", "BASE_VULN", "TWO_SINKS", "HELPER_BOOL_IGNORED", "MISSING_PRECOND", "Case05", "Case10"):
        assert other not in repair, other                     # nothing about any form the rule gets right
    assert sorted(p.name for p in (t.ws / "examples").rglob("*.java")) == ["Case03.java", "Case03Helper.java",
                                                                         "Case06.java"]
    assert (t.ws / "query.ql").read_text() == "import ContainmentGuard\nselect 1\n"
    assert "module E1 {" in (t.ws / "ContainmentGuard.qll").read_text()       # the installed slot, as the prompt says
    assert s["admitted"] and s["repairs"] == 1 and [v["kept"] for v in s["versions"]] == [True, True]
    assert s["pairs_completed"] == 3 and s["gain_over_builtin"] == {"pairs": 1,
                                                                    "pairs_beyond": ["HELPER_BOOL/HELPER_BOOL_IGNORED"]}
    assert all(c["ok"] for c in s["criteria"].values()) and s["why"] == []
    assert host.scored[0] == L.BUILTIN_SLOT and "E1::prerequisites" in host.scored[1]   # built-in first, then entries


def test_a_worse_revision_does_not_replace_the_current_entry_and_two_rounds_is_the_limit(tmp_path):
    worse = entry("v0").replace("// v0", "// v0\n// WIDE")         # silences everything: fewer forms right
    s, paths, (t,), _ = build(tmp_path, entry("v0"), worse, entry("v0"))
    assert [i["phase"] for i in t.invocations] == ["write_entry", "repair_entry_1", "repair_entry_2"]
    assert [(v["version"], v["kept"], v["unchanged"]) for v in s["versions"]] == [(0, True, False), (1, False, False),
                                                                                (2, True, True)]
    assert not s["admitted"] and s["repairs"] == 2
    assert any(w.startswith("A2: no alert where one is expected") for w in s["why"])
    assert s["scorecard"]["forms_right"] == 4                    # v0's: 6 applicable forms, 2 wrong


def test_a_rule_that_does_not_run_gets_codeqls_errors_and_one_not_in_the_form_its_problems(tmp_path):
    broken = entry("BROKEN")
    unformed = "import java\npredicate recognizes(Expr c, Expr v, DataFlow::Node node) { any() }\n"
    s, paths, (t,), _ = build(tmp_path, broken, unformed, entry("v1"))
    assert "The rule could not be run on the programs" in t.prompts["repair_entry_1"]
    assert "CodeQL reported (compile)" in t.prompts["repair_entry_1"]
    assert "`entry.qll` is not in the required form: it does not define `predicate prerequisites" in \
        t.prompts["repair_entry_2"]
    assert s["admitted"] and [v["error_kind"] for v in s["versions"]] == ["compile", "format", None]


# -- an attempt's records ---------------------------------------------------------------------------------------------

def test_an_admitted_entry_is_recorded_with_its_summary_hashes_and_journal(tmp_path):
    s, paths, (t,), _ = build(tmp_path, entry("v1"))
    root = L.store(paths, "dev")
    out = root / "entries" / f"{CVE}-fit1-1"
    assert (out / "entry.qll").read_text() == L.with_bindingset(entry("v1"))
    assert (out / "slot.qll").read_text() == L.slot_library(L.with_bindingset(entry("v1")))     # the runners' load_fit
    assert (out / "conditions.txt").read_text() == "conditions after write_entry\n"
    saved = json.loads((out / "summary.json").read_text())
    assert saved == json.loads(json.dumps(s, default=str))
    assert saved["operation"] == {"type": "Files", "member": "write", "operand": "Path"}       # the verified call's
    assert saved["fixture_operation"] == saved["operation"]
    assert saved["operation_locations"] == [{"operation": saved["operation"], "where": "fix",
                                             "file": "src/main/java/org/A.java", "line": 12, "outside_check": True,
                                             "carries_checked": True, "file_operation": True}] \
        and saved["operation_review"] is None
    assert saved["check_calls"] == [{"type": "File", "member": "getCanonicalPath"}, {"type": "String",
                                                                                     "member": "startsWith"}]
    assert saved["provenance"]["groups"] == {"origin_group": "zip-slip-2018", "related_group": "plexus"}
    assert saved["provenance"]["model"] == "claude-sonnet-5-5" and saved["provenance"]["fixture_sha256"] == "fx"
    assert set(saved["files_sha256"]) == {"entry.qll", "conditions.txt", "slot.qll"} and saved["repairs"] == 0
    assert saved["tokens"]["total"]["total"] == 0
    assert saved["tokens"]["runs"].keys() == {t.run_id, f"{t.run_id}-lift", f"{t.run_id}-lift2"}  # every run it may start
    assert saved["provenance"]["runs"] == [f"{t.run_id}-lift", t.run_id]                         # the runs it started
    assert [x["lift_run"] for x in saved["lifts"]] == [f"{t.run_id}-lift"] and saved["lifts"][0]["usable"]
    assert saved["no_conditions"] == {"ran": True, "forms_changed": {}, "alerts_changed": [],
                                      "scorecard": saved["no_conditions"]["scorecard"]}
    rows = L._jsonl(root / "attempts.jsonl")
    assert [r["event"] for r in rows] == ["started", "lift", "finished"] and rows[2]["decided"] and rows[2]["admitted"]
    assert rows[1]["lift"] == {"lift_run": f"{t.run_id}-lift", "usable": True, "stage": None, "why": None,
                               "fixture_sha256": "fx", "labels": None}
    full = json.loads((t.run_dir / "library_summary.json").read_text())
    assert full["invocations"] == [{"phase": "write_entry"}] and full["factoring"]["accepted"]
    with pytest.raises(SystemExit, match="already has its fit-1 entry"):
        build(tmp_path, entry("v1"))


def test_an_unusable_fixture_ends_the_attempt_before_any_window(tmp_path):
    lifted = []

    def unusable(cve, lift_run, *, paths):
        lifted.append(lift_run)
        why = "the patch removes code" if len(lifted) == 1 else "WRONG_VALUE is not applicable (x)"
        return {"lift_run": lift_run, "usable": False, "stage": "grounding" if len(lifted) == 1 else "wrong_value",
                "why": why, "fixture_sha256": "fx"}
    s, paths, targets, hosts = build(tmp_path, prepare=unusable)
    assert targets == [] and hosts == [] and s["decided"] and not s["admitted"]
    assert len(lifted) == 2 and lifted[0].endswith("-lift") and lifted[1] == lifted[0] + "2"
    assert s["why"] == ["no usable fixture in 2 lifts: lift 1 (grounding): the patch removes code; lift 2 "
                        "(wrong_value): WRONG_VALUE is not applicable (x)"]
    assert [x["stage"] for x in s["lifts"]] == ["grounding", "wrong_value"] and s["files_sha256"] == {}


def test_a_stopped_window_leaves_an_undecided_attempt_that_may_be_repeated(tmp_path):
    def stop(t, phase, prompt):
        raise RuntimeError("rate_limited: usage limit")
    paths = LwtPaths(repo=REPO_ROOT, data=tmp_path)
    make = partial(FakeTarget, paths=paths, windows=stop)
    s = L.build_entry(CVE, 1, paths=paths, batch="dev", make_target=make, prepare=usable, make_host=FakeHost,
                      factor_step=fake_factor, make_place=fake_placer)
    assert s["stopped"] == "rate_limited: usage limit" and not s["decided"] and not s["admitted"]
    s2, *_ = build(tmp_path, entry("v1"))
    assert s2["attempt"] == f"{CVE}-fit1-2" and s2["admitted"]


def test_prepare_lifts_from_public_inputs_and_records_where_a_fixture_fails(tmp_path):
    seen = {}
    shown = [{"where": "src/E.java, E.write, lines 3-9", "text": "void write() {}", "distance": 1, "calls": [5]}]

    def lift(cve, *, paths, run_id, public_only, reached):
        seen.update(cve=cve, run_id=run_id, public_only=public_only, reached=reached)
        return {"fixture": None, "fixture_error": "no BaseFixture.java written", "provenance": {"prompt_version": "v4"}}
    rec = L.prepare_contrasts(CVE, "l-x-lift", paths=LwtPaths(repo=REPO_ROOT, data=tmp_path), lift=lift,
                              reached=lambda paths, cve: shown)
    assert seen == {"cve": CVE, "run_id": "l-x-lift", "public_only": True,
                    "reached": [("src/E.java, E.write, lines 3-9", "void write() {}")]}     # the lift sees them (S6-L08)
    assert rec["usable"] is False and (rec["stage"], rec["why"]) == ("lift", "no BaseFixture.java written")
    assert rec["reached"] == [{"where": "src/E.java, E.write, lines 3-9", "distance": 1, "calls": [5]}]
    assert rec["prompt_version"] == "v4"

    def limited(cve, *, paths, run_id, public_only, reached):   # a rate limit is a stop, never an unusable fixture
        return {"fixture": None, "fixture_error": "window error: rate_limited",
                "invocation": {"error_kind": "rate_limited"}}
    with pytest.raises(RuntimeError, match="rate_limited"):
        L.prepare_contrasts(CVE, "l-y-lift", paths=LwtPaths(repo=REPO_ROOT, data=tmp_path), lift=limited,
                            reached=lambda paths, cve: [])


def test_only_construction_subjects_get_entries(tmp_path):
    with pytest.raises(SystemExit, match="not a construction subject"):
        build(tmp_path, entry("v1"), cve="CVE-2020-35460")
    assert not (tmp_path / "runs").exists()


# -- the fit and the report -------------------------------------------------------------------------------------------

def test_a_fit_freezes_admitted_entries_once_and_charges_every_attempt(tmp_path):
    build(tmp_path, entry("v0"), entry("v0"), entry("v0"))       # CVE-2018-1002200: rejected
    paths = LwtPaths(repo=REPO_ROOT, data=tmp_path)
    make = partial(FakeTarget, paths=paths, windows=windows(entry("v1")))
    L.build_entry("CVE-2018-1002202", 1, paths=paths, batch="dev", make_target=make, prepare=usable,
                  make_host=FakeHost, factor_step=fake_factor, make_place=fake_placer)
    copy = tmp_path / "reports" / "fit1"
    lib = L.freeze_fit(1, paths=paths, batch="dev", copy_to=copy)
    assert [e["source_cve"] for e in lib["entries"]] == ["CVE-2018-1002202"]
    assert [r["source_cve"] for r in lib["rejected"]] == [CVE]
    assert lib["missing"] == ["CVE-2018-1002201", "CVE-2022-4244", "CVE-2023-37460"]
    assert len(lib["cost"]["runs"]) == 6 and lib["entries_digest"]   # per attempt: the two lifts it may start, its run
    assert lib["attempts"] == [f"{CVE}-fit1-1", "CVE-2018-1002202-fit1-1"]
    fit = L.store(paths, "dev") / "fit1"
    assert (fit / "entries" / "CVE-2018-1002202" / "entry.qll").read_text() == L.with_bindingset(entry("v1"))
    assert json.loads((copy / "LIBRARY.json").read_text())["entries_digest"] == lib["entries_digest"]
    with pytest.raises(SystemExit, match="already frozen"):
        L.freeze_fit(1, paths=paths, batch="dev", copy_to=copy)
    text = L.report(paths=paths, batch="dev")
    assert f"| {CVE}-fit1-1 | usable | accepted | yes | 2 | yes | no | no | no | no |" in text
    assert "| CVE-2018-1002202-fit1-1 | usable | accepted | yes | 0 | yes | yes | yes | yes | yes |" in text
    assert ("Protected operation (for offers): `Files.write` taking `Path`, verified at `A.java:12` (in a fix method; "
            "outside the check, its argument carrying the checked value); the fixture's: `Files.write` taking "
            "`Path`.") in text and "### dev-fit1" in text
    assert "| entry | ✓ | ✓ | ✓ | ✓ | (✗) | ✓ | ✓ | 6/6 | 3/3 |" in text
    assert "| built-in | ✓ | ✗ | ✓ | ✓ | (✗) | ✓ | ✓ | 5/6 | 2/3 |" in text


# -- the scratch control -----------------------------------------------------------------------------------------------

def test_scratch_drafts_and_repairs_a_rule_for_a_target_from_public_inputs_without_storing_it(tmp_path):
    paths = LwtPaths(repo=REPO_ROOT, data=tmp_path)
    factored = tmp_path / "factored" / "query.ql"
    seen = {}

    def make_target(seed_run, run_id, **kw):
        seen.update(kw)
        return FakeTarget(seed_run, run_id, **kw, paths=paths, windows=windows(entry("v0"), entry("v0"), entry("v1")))
    r = L.scratch("q-target-run", factored, "s-1", paths=paths, make_target=make_target, prepare=usable,
                  make_host=FakeHost, make_place=fake_placer)
    assert seen == {"stage": L.SCRATCH_STAGE, "condition": "S6", "seed_query": factored, "public_only": True,
                    "require_accepted": False, "retrieval": False}   # a rejected run's query gets a rule too
    assert [v["version"] for v in r["versions"]] == [0, 1, 2] and r["stopped"] is None
    rule = Path(r["rule"]["dir"])
    assert (rule / "entry.qll").read_text() == L.with_bindingset(entry("v1"))
    assert "E1::prerequisites" in (rule / "slot.qll").read_text()
    assert r["rule"]["scorecard"]["all_right"] and r["rule"]["slot.qll_sha256"]
    assert json.loads((paths.runs / "s-1" / "scratch_summary.json").read_text())["rule"]["version"] == 2
    assert not (tmp_path / "data" / "stage6").exists()           # nothing stored in the library

    def unusable(cve, lift_run, *, paths):
        (paths.runs / lift_run).mkdir(parents=True)
        return {"lift_run": lift_run, "usable": False, "stage": "reach", "why": "not reached"}
    r = L.scratch("q-target-run", factored, "s-2", paths=paths, prepare=unusable, make_host=FakeHost,
                  make_target=lambda *a, **kw: FakeTarget(*a, **kw, paths=paths, windows=windows(entry("v0"))),
                  make_place=fake_placer)
    assert [v["version"] for v in r["versions"]] == [0] and r["rule"]["scorecard"]["error_kind"] == "no_host"
    assert [x["lift_run"] for x in r["fixture"]["lifts"]] == ["s-2-lift", "s-2-lift2"]      # both lifts recorded
    assert r["lift_run"] == "s-2-lift" and r["runs"] == ["s-2-lift", "s-2-lift2", "s-2"]   # and both charged


def fake_labels(run_dir: Path, verdicts: dict) -> dict:
    """The execution label check, faked: every made form agrees unless VERDICTS says otherwise (None: unevaluated)."""
    m = json.loads((run_dir / "contrast" / "manifest.json").read_text())
    return {"classes": [{"kind": f["kind"], "agrees": verdicts.get(f["kind"], True), "file_agrees": True,
                         "why": None if verdicts.get(f["kind"], True) else "not as labelled"} for f in C.made(m)]}


def _toolchain(tmp_path, monkeypatch, *, decoy=None, verdicts=None, reach=None):
    """A fake toolchain for the real expansion: javac that accepts everything, the decoy check, the call resolver,
    the label check and the database build."""
    javac = tmp_path / "javac"
    javac.write_text("#!/bin/sh\nexit 0\n")
    javac.chmod(0o755)
    monkeypatch.setattr(C, "javac_path", lambda p: javac)
    monkeypatch.setattr(C, "decoy_rejected", lambda fx, javac: decoy)        # the decoy check runs Java
    monkeypatch.setattr(C, "resolved_calls", lambda text, javac: [])        # so does the call resolver (S6-C03)
    monkeypatch.setattr(L, "label_check", lambda run_dir, manifest, javac: fake_labels(run_dir, verdicts or {}))
    reach = {"usable": True} if reach is None else reach
    monkeypatch.setattr(C, "build", lambda run_dir, *, paths: {"db_key": "dbk", "usable": reach["usable"],
                                                               "why": None if reach["usable"] else "not reached"})


def _lifter(fix: dict):
    from test_contrast import FIXTURE

    def lift(cve, *, paths, run_id, public_only, reached):
        frozen = paths.runs / run_id / "fixture" / "BaseFixture.java"
        frozen.parent.mkdir(parents=True)
        frozen.write_text(FIXTURE)
        return {"fixture": str(frozen), "fixture_sha256": "fx", "fixture_error": None,
                "invocation": {"error_kind": None}, "provenance": {"fix": fix["record"], "prompt_version": "v4"}}
    return lift


def test_prepare_expands_a_grounded_lift_and_records_its_forms_pairs_and_reach(tmp_path, monkeypatch):
    from test_contrast import AFTER, BEFORE, FIX, fix_of
    paths = LwtPaths(repo=REPO_ROOT, data=tmp_path)
    reach = {"usable": True}
    _toolchain(tmp_path, monkeypatch, reach=reach)
    fix = {"record": FIX}
    prep = partial(L.prepare_contrasts, lift=_lifter(fix), reached=lambda paths, cve: [])
    rec = prep(CVE, "l-a-lift", paths=paths)
    assert rec["usable"] and rec["db_key"] == "dbk" and rec["grounded"]
    assert rec["manifest"] == str(paths.runs / "l-a-lift" / "contrast" / "manifest.json") and rec["host_query_sha256"]
    assert rec["forms"]["MISSING_PRECOND"]["applicable"] is False and rec["forms"]["BASE_FIXED"]["applicable"]
    assert {"safe": "HELPER_BOOL", "broken": "HELPER_BOOL_IGNORED"} in rec["pairs"]
    assert rec["labels"]["usable"] and rec["dropped"] == [] and rec["labels"]["forms"]["WRONG_VALUE"]["agrees"]
    reach["usable"] = False
    rec = prep(CVE, "l-b-lift", paths=paths)
    assert (rec["usable"], rec["stage"], rec["why"]) == (False, "reach", "not reached")
    fix["record"] = fix_of((BEFORE, AFTER.replace("write( f, data, buffer );", "write( f.toPath(), data, buffer );")))
    rec = prep(CVE, "l-c-lift", paths=paths)                 # the fix rewrites the operation: not grounded (S6-C13)
    assert (rec["usable"], rec["stage"]) == (False, "grounding") and "rewrites or removes" in rec["why"]


def test_execution_must_confirm_the_labels_and_wrong_value_before_a_fixture_counts(tmp_path, monkeypatch):   # S6-L07
    from test_contrast import FIX
    paths = LwtPaths(repo=REPO_ROOT, data=tmp_path)
    verdicts = {"BASE_FIXED": False}                           # execution contradicts the fixed form's label
    _toolchain(tmp_path, monkeypatch, verdicts=verdicts)
    prep = partial(L.prepare_contrasts, lift=_lifter({"record": FIX}), reached=lambda paths, cve: [])
    rec = prep(CVE, "l-l1-lift", paths=paths)
    assert (rec["usable"], rec["stage"]) == (False, "labels") and "contradicts the labels of ['BASE_FIXED']" in rec["why"]
    verdicts.clear()
    verdicts.update(WRONG_VALUE=None)                          # the wrong value cannot be run: never dropped
    rec = prep(CVE, "l-l2-lift", paths=paths)
    assert (rec["usable"], rec["stage"]) == (False, "labels") and "WRONG_VALUE's label is not confirmed" in rec["why"]
    verdicts.clear()
    verdicts.update(HELPER_VOID=None)                          # another form it cannot run is dropped
    rec = prep(CVE, "l-l3-lift", paths=paths)
    assert rec["usable"] and rec["dropped"] == ["HELPER_VOID"] and rec["labels"]["forms"]["HELPER_VOID"]["agrees"] is None
    m = L.effective_manifest(json.loads(Path(rec["manifest"]).read_text()), rec["dropped"])
    void = next(f for f in m["forms"] if f["kind"] == "HELPER_VOID")
    assert void["applicable"] is False and "dropped" in void["why"]
    assert {"safe": "HELPER_VOID", "broken": "HELPER_VOID_AFTER"} not in m["pairs"] and m["pairs"]


def test_an_any_prerequisites_gets_its_bindingset_and_nothing_else_changes(tmp_path):
    code = entry("x")
    added = L.with_bindingset(code)
    assert "bindingset[c, v, node]\npredicate prerequisites(Expr c, Expr v, DataFlow::Node node) { any() }" in added
    assert added.replace("bindingset[c, v, node]\n", "") == code
    assert L.with_bindingset(added) == added                      # never twice
    named = "/** doc */\n  predicate prerequisites(Expr chk, Expr val, DataFlow::Node n) {\n    any()\n  }\n"
    assert L.with_bindingset(named) == ("/** doc */\n  bindingset[chk, val, n]\n  predicate prerequisites(Expr chk, "
                                        "Expr val, DataFlow::Node n) {\n    any()\n  }\n")
    real = "predicate prerequisites(Expr c, Expr v, DataFlow::Node node) { exists(c.getAChildExpr()) }\n"
    assert L.with_bindingset(real) == real
    s, paths, (t,), _ = build(tmp_path, entry("v1"))
    stored = (L.store(paths, "dev") / "entries" / f"{CVE}-fit1-1" / "entry.qll").read_text()
    assert stored == L.with_bindingset(entry("v1")) and s["files_sha256"]["entry.qll"]


def test_an_unusable_first_lift_is_lifted_again_once_and_the_attempt_goes_on_with_the_second(tmp_path):
    def second_only(cve, lift_run, *, paths):
        if lift_run.endswith("-lift"):
            (paths.runs / lift_run).mkdir(parents=True)
            return {"lift_run": lift_run, "usable": False, "stage": "wrong_value", "why": "not applicable"}
        return usable(cve, lift_run, paths=paths)
    s, paths, (t,), (host,) = build(tmp_path, entry("v1"), prepare=second_only)
    assert s["admitted"] and [x["usable"] for x in s["lifts"]] == [False, True]
    assert host.src == paths.runs / f"{t.run_id}-lift2" / "contrast" / "src"       # the second lift's fixture
    assert s["fixture"]["lift_run"] == f"{t.run_id}-lift2"
    assert s["provenance"]["runs"] == [f"{t.run_id}-lift", f"{t.run_id}-lift2", t.run_id]
    text = L.report(paths=paths, batch="dev")
    assert "| usable, lift 2 |" in text and "unusable at wrong_value: not applicable" in text


def test_the_entry_without_its_prerequisites_is_scored_as_a_diagnostic_never_a_gate(tmp_path):
    s, paths, _, (host,) = build(tmp_path, entry("v1 // COND"))
    assert s["admitted"]                                       # the diagnostic decides nothing
    nc = s["no_conditions"]
    assert nc["forms_changed"] == {"WRONG_VALUE": {"entry": True, "no_conditions": False}}
    assert nc["alerts_changed"] == ["WRONG_VALUE line 9: an alert with, no alert without"]
    assert "E1::prerequisites" not in host.scored[-1] and "E1::recognizes(c, v, node))" in host.scored[-1]
    assert "forms changed: WRONG_VALUE right with, wrong without" in L.report(paths=paths, batch="dev")


def test_a_fixture_without_an_applicable_wrong_value_is_not_usable(tmp_path, monkeypatch):
    from test_contrast import FIX
    paths = LwtPaths(repo=REPO_ROOT, data=tmp_path)
    _toolchain(tmp_path, monkeypatch, decoy="the check rejects the decoy")     # WRONG_VALUE skipped
    monkeypatch.setattr(L, "label_check",
                        lambda run_dir, manifest, javac: pytest.fail("no label check for an unusable fixture"))
    monkeypatch.setattr(C, "build", lambda run_dir, *, paths: pytest.fail("no database for an unusable fixture"))
    prep = partial(L.prepare_contrasts, lift=_lifter({"record": FIX}), reached=lambda paths, cve: [])
    rec = prep(CVE, "l-w-lift", paths=paths)
    assert (rec["usable"], rec["stage"]) == (False, "wrong_value") and rec["why"].startswith("WRONG_VALUE is not")
    rec = L.prepare_fixture(CVE, "l-w2", paths=paths, prepare=prep)
    assert [x["lift_run"] for x in rec["lifts"]] == ["l-w2-lift", "l-w2-lift2"] and not rec["usable"]


def test_the_prompts_put_the_whole_check_in_recognizes_and_only_upstream_conditions_in_prerequisites():
    for prompt in (L.ENTRY_PROMPT, L.REPAIR_PROMPT):
        text = " ".join(prompt.read_text().split())
        assert "that `node` is a use of the same value as `v`" in text and "the reaction that blocks the use" in text
        assert "the check taking effect before the use" in text and "upstream" in text and "normalized form" in text
        assert "bindingset[c, v, node]" in text
        assert ("`recognizes` should also hold when `node` is a read of the checked value inside the check itself; such "
                "a read is part of the check and does not need to come after it.") in text   # the check's own reads


def _events(path: Path, servers, tools) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"type": "system", "subtype": "init", "tools": ["Read", *tools],
                                "mcp_servers": [{"name": n, "status": "connected"} for n in servers]}) + "\n")
    return path


def test_each_window_offers_the_codeql_server_only_and_an_offer_beyond_it_stops_the_attempt(tmp_path):   # S6-L01
    ok = L.startup_tools(_events(tmp_path / "a" / "events.jsonl", ["codeql"], ["mcp__codeql__codeql_diagnostics"]))
    assert ok == {"mcp_servers": ["codeql"], "mcp_tools": ["mcp__codeql__codeql_diagnostics"]}
    assert L.check_startup("write_entry", ok, L.CODEQL_ONLY)["startup"] == ok
    leak = L.startup_tools(_events(tmp_path / "b" / "events.jsonl", ["codeql", "chroma"],
                                   ["mcp__codeql__codeql_diagnostics", "mcp__chroma__chroma_query_documents"]))
    with pytest.raises(RuntimeError, match="isolation_violation: window write_entry offered"):
        L.check_startup("write_entry", leak, L.CODEQL_ONLY)
    with pytest.raises(RuntimeError, match="lift_fixture"):           # the lift offers no MCP server at all
        L.check_startup("lift_fixture", ok, ())
    assert L.startup_tools(tmp_path / "none.jsonl") is None

    def window(t, phase, prompt):                    # a Target window whose startup offers retrieval
        t.invocations[-1]["events"] = str(_events(t.run_dir / "invocations" / phase / "events.jsonl",
                                                  ["codeql", "chroma"], ["mcp__chroma__chroma_query_documents"]))
    paths = LwtPaths(repo=REPO_ROOT, data=tmp_path / "d")
    s = L.build_entry(CVE, 1, paths=paths, batch="dev", prepare=usable, make_host=FakeHost, factor_step=fake_factor,
                      make_target=partial(FakeTarget, paths=paths, windows=window), make_place=fake_placer)
    assert s["stopped"].startswith("isolation_violation: window write_entry offered") and not s["decided"]


def test_the_retrieval_switch_leaves_the_codeql_server_alone(tmp_path):
    from lwt.mcp import mcp_servers
    paths = LwtPaths(repo=REPO_ROOT, data=tmp_path)
    both = mcp_servers(paths, workspace=tmp_path / "w", corpus_copy=tmp_path / "c", corpus_home=tmp_path / "h",
                       private=tmp_path / "p")
    alone = mcp_servers(paths, workspace=tmp_path / "w", corpus_copy=None, corpus_home=None, private=tmp_path / "q",
                        retrieval=False)
    assert sorted(both) == ["chroma", "codeql"] and sorted(alone) == ["codeql"]
    assert alone["codeql"]["args"][-2:] == both["codeql"]["args"][-2:]


def test_the_operation_check_query_looks_in_fix_methods_and_the_source_methods_they_reach():      # S6-L02
    ql = L.verify_ql(["src/main/java/org/x/Unzip.java::Unzip.initExtractFile", "src/A.java::run"],
                     {"type": "FileOutputStream", "member": "<init>", "operand": "File"}, "completePath")
    assert ('m.getFile().getAbsolutePath().matches("%/src/main/java/org/x/Unzip.java") and m.getName() = '
            '"initExtractFile" and m.getDeclaringType().getName() = "Unzip"') in ql
    assert 'm.getFile().getAbsolutePath().matches("%/src/A.java") and m.getName() = "run"\n' in ql
    assert 'getConstructedType().getASupertype*().hasName("FileOutputStream")' in ql and "lwtReached(caller)" in ql
    assert 'arg.getType().(RefType).getASupertype*().hasName("File")' in ql and 'v.getName() = "completePath"' in ql
    assert 'c.(MethodCall).getMethod().hasName("copy")' in L.verify_ql([], {"type": "Files", "member": "copy",
                                                                           "operand": "Path"})
    assert "none()" in L.verify_ql([], {"type": "Files", "member": "copy", "operand": "Path"})
    with pytest.raises(AssertionError):
        L.verify_ql([], {"type": "Files\") or any() or (\"", "member": "copy", "operand": "Path"})
    # the witness: the call outside the check whose argument carries the checked value (Astra's zip4j probe)
    v = L.read_verification([("FileOutputStream|<init>|File|fix|check|checked|file", "src/Unzip.java", 140),
                             ("FileOutputStream|<init>|File|fix|outside|checked|file", "src/Unzip.java", 152),
                             ("FileOutputStream|<init>|File|reached|outside|other|file", "src/Split.java", 119)])
    assert v["found"] and (v["witness"]["line"], v["review"]) == (152, None)
    assert [(m["line"], m["outside_check"], m["carries_checked"]) for m in v["matches"]] == [
        (152, True, True), (140, False, True), (119, True, False)]
    # a call on another value is kept, and marked for an operator's review (Astra's plexus-archiver probe)
    v = L.read_verification([("FileOutputStream|<init>|File|fix|outside|other|file", "src/AbstractUnArchiver.java", 336)])
    assert v["witness"]["line"] == 336 and "0 of 1 matching calls that read or write a file" in v["review"]
    assert not L.read_verification([])["found"]
    assert "lwtFileOperation(c) then effect = \"file\"" in ql and "predicate lwtFileOperation(Call call) {\n" in ql
    assert L.FILE_OPERATION_QL in L.reached_ql([])        # one predicate: the methods shown and the operations offered


def test_a_fixture_whose_operation_the_fixed_code_does_not_make_is_unusable_and_lifted_again(tmp_path, monkeypatch):
    paths = LwtPaths(repo=REPO_ROOT, data=tmp_path)
    fixed = Case("reference-fixed", "reference", tmp_path, None, ("src/A.java::A.extract",), (), False)
    monkeypatch.setattr(C, "_db", lambda runner, src: "db")
    calls = {"n": 0}

    def describe(runner, db, manifest, out):
        calls["n"] += 1           # the first lift writes with Files.copy(Path), the second with new FileOutputStream(File)
        op = "Files|copy|Path" if calls["n"] == 1 else "FileOutputStream|<init>|File"
        return L.read_description([f"operation|{op}", "check|String|startsWith"])
    monkeypatch.setattr(L, "describe_fixture", describe)
    seen = []

    def verify(runner, case, op, out, checked=None):
        seen.append(checked)
        return L.read_verification([("FileOutputStream|<init>|File|fix|outside|checked|file", "src/A.java", 347)]
                                   if op["type"] == "FileOutputStream" else [])
    monkeypatch.setattr(L, "verify_operation", verify)

    def prepare(cve, lift_run, *, paths):
        (paths.runs / lift_run / "contrast").mkdir(parents=True)
        (paths.runs / lift_run / "contrast" / "manifest.json").write_text(json.dumps({"checked": "f"}))
        return {"lift_run": lift_run, "usable": True, "stage": None, "why": None}
    rec = L.prepare_fixture(CVE, "l-o", paths=paths, prepare=prepare, place=L.operation_placer(paths, None, fixed))
    first, second = rec["lifts"]
    assert (first["usable"], first["stage"]) == (False, "operation") and seen == ["f", "f"]   # the fixture's checked value
    assert first["why"] == ("the fixture's protected operation Files.copy(Path) is not an actual call in a fix method "
                            "or in a source method one reaches of the fixed code")
    assert second["usable"] and rec["operation_check"]["witness"]["line"] == 347 and not rec["operation_check"]["review"]
    assert rec["fixture_operation"]["operation"] == {"type": "FileOutputStream", "member": "<init>", "operand": "File"}


def test_a_stop_in_the_second_lift_keeps_the_first_lift_in_the_record_and_the_journal(tmp_path):      # S6-L03
    def prepare(cve, lift_run, *, paths):
        if lift_run.endswith("-lift2"):
            raise RuntimeError("rate_limited: the lifting window was stopped")
        return {"lift_run": lift_run, "usable": False, "stage": "wrong_value", "why": "not applicable"}
    s, paths, targets, _ = build(tmp_path, prepare=prepare)
    assert targets == [] and s["stopped"] == "rate_limited: the lifting window was stopped" and not s["decided"]
    assert [x["lift_run"].rsplit("-", 1)[1] for x in s["lifts"]] == ["lift"] and s["lifts"][0]["stage"] == "wrong_value"
    rows = L._jsonl(L.store(paths, "dev") / "attempts.jsonl")
    assert [r["event"] for r in rows] == ["started", "lift", "finished"]
    assert rows[1]["lift"]["stage"] == "wrong_value" and rows[1]["runs"] == rows[0]["runs"]


def test_an_operator_stop_in_scratch_still_records_its_runs_and_usage(tmp_path):                      # S6-L03
    from lwt.process import Stopped
    paths = LwtPaths(repo=REPO_ROOT, data=tmp_path)

    def stop(t, phase, prompt):
        raise Stopped("stopped while waiting for a CodeQL slot")
    with pytest.raises(Stopped):
        L.scratch("q-target-run", tmp_path / "factored" / "query.ql", "s-3", paths=paths, prepare=usable,
                  make_host=FakeHost, make_place=fake_placer,
                  make_target=lambda *a, **kw: FakeTarget(*a, **kw, paths=paths, windows=stop))
    r = json.loads((paths.runs / "s-3" / "scratch_summary.json").read_text())
    assert r["stopped"].startswith("operator stop (Stopped)") and r["runs"] == ["s-3-lift", "s-3"]
    assert r["tokens"]["runs"].keys() == {"s-3-lift", "s-3"} and [x["usable"] for x in r["lifts"]] == [True]


def test_an_older_record_shows_its_operation_as_the_fixtures_never_as_verified(tmp_path):                # S6-L09
    s, paths, _, _ = build(tmp_path, entry("v1"))
    out = L.store(paths, "dev") / "entries" / f"{CVE}-fit1-1" / "summary.json"
    old = json.loads(out.read_text())
    for k in ("operation_locations", "operation_review", "fixture_operation"):
        old.pop(k)                                             # a record from before the source verification
    out.write_text(json.dumps(old))
    text = L.report(paths=paths, batch="dev")
    assert ("Protected operation (from the fixture; its verification in the source code was not recorded): "
            "`Files.write` taking `Path`.") in text and "verified at" not in text


def test_the_lift_sees_the_fix_methods_in_both_versions_and_the_reached_methods(tmp_path):              # S6-L08
    from types import SimpleNamespace
    src = tmp_path / "data" / "subjects" / "src" / "CVE-2018-1002202"
    for version, body in (("fixed", "check(name);\n        write(name);"), ("vulnerable", "write(name);")):
        f = src / version / "src" / "main" / "java" / "net" / "lingala" / "zip4j" / "unzip" / "Unzip.java"
        f.parent.mkdir(parents=True)
        f.write_text("class Unzip {\n    private void initExtractFile(String name) {\n        " + body + "\n    }\n}\n")
    (src / "fix.cve.diff").write_text("diff --git a/x b/x\n")
    (tmp_path / "data" / "subjects" / "manifests").mkdir(parents=True)
    (tmp_path / "data" / "subjects" / "manifests" / "CVE-2018-1002202.json").write_text('{"repository": "o/r"}')
    paths = LwtPaths(repo=REPO_ROOT, data=tmp_path)
    reached = [("src/main/java/net/lingala/zip4j/unzip/UnzipEngine.java, UnzipEngine.getOutputStream, lines 416-437",
                "private FileOutputStream getOutputStream() {\n    return new FileOutputStream(file);\n}")]

    def window(req, **kw):
        return SimpleNamespace(invocation_id="i", error_kind=None, stopped_by=None, violations=[], models_seen=set(),
                               duration_s=1.0, usage=None)
    s = C.lift("CVE-2018-1002202", paths=paths, run_id="c-v4", run=window, public_only=True, reached=reached)
    text = (paths.runs / "c-v4" / "work" / "method.java").read_text()
    assert text.index("check(name);") < text.index("// the same method before the fix") < text.index(
        "// a method the changed method reaches through calls: src/main/java/net/lingala/zip4j/unzip/UnzipEngine.java")
    assert "return new FileOutputStream(file);" in text
    assert s["provenance"]["prompt_version"] == C.PROMPT_VERSION and s["provenance"]["reached_methods"] == [reached[0][0]]


def test_the_reached_methods_are_the_nearest_with_file_calls_capped_in_number_and_lines(tmp_path):    # S6-L08
    def method(name, n):
        return f"    void {name}() {{\n" + "".join(f"        step{i}();\n" for i in range(n)) + "    }\n"
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "E.java").write_text("class E {\n" + method("near", 3) + method("far", 3) + method("big", 400)
                                             + method("other", 2) + "}\n")
    lines = (tmp_path / "src" / "E.java").read_text().splitlines()
    at = {n: next(i for i, x in enumerate(lines, 1) if f"void {n}()" in x) for n in ("near", "far", "big", "other")}
    results = [(f"E|near|1|{at['near']}", "src/E.java", at["near"] + 1),
               (f"E|far|3|{at['far']}", "src/E.java", at["far"] + 2),
               (f"E|big|2|{at['big']}", "src/E.java", at["big"] + 1),          # over the 300-line cap: left out
               (f"E|other|2|{at['other']}", "src/E.java", at["other"] + 1),
               (f"E|fix|0|{at['near']}", "src/E.java", 3)]                     # a fix method itself: not added
    shown = L.reached_sources(results, tmp_path)
    assert [m["method"] for m in shown] == ["near", "other", "far"]          # nearest first, at most three
    assert shown[0]["where"] == f"src/E.java, E.near, lines {at['near']}-{at['near'] + 4}"
    assert "step2();" in shown[0]["text"]
    assert len(L.reached_sources(results, tmp_path, limit=1)) == 1


def test_a_witness_needs_flow_from_the_checked_value_or_the_operators_accepting_decision(tmp_path, monkeypatch):  # S6-L02
    paths = LwtPaths(repo=REPO_ROOT, data=tmp_path)
    fixed = Case("reference-fixed", "reference", tmp_path, None, ("src/A.java::A.extract",), (), False)
    monkeypatch.setattr(C, "_db", lambda runner, src: "db")
    monkeypatch.setattr(L, "describe_fixture", lambda runner, db, manifest, out: L.read_description(
        ["operation|FileOutputStream|<init>|File"]))
    flow = {"value": "checked"}
    monkeypatch.setattr(L, "verify_operation", lambda runner, case, op, out, checked=None: L.read_verification(
        [(f"FileOutputStream|<init>|File|reached|outside|{flow['value']}|file", "src/E.java", 432)]))
    site = {"file": "src/E.java", "line": 432, "callee": "FileOutputStream.<init>", "operand": "File"}

    def lift(n):
        run = f"l-d{n}-lift"
        (paths.runs / run / "contrast").mkdir(parents=True)
        (paths.runs / run / "contrast" / "manifest.json").write_text(json.dumps({"checked": "p"}))
        return {"lift_run": run, "usable": True, "stage": None, "why": None}
    place = L.operation_placer(paths, None, fixed, CVE, {})
    assert place(lift(1))["operation_rule"] == "flow"                     # flow: accepted automatically
    flow["value"] = "other"
    rec = place(lift(2))                                                  # no flow, no decision: unusable
    assert (rec["usable"], rec["stage"], rec["operation_rule"]) == (False, "operation", "no decision")
    assert "no flow from the checked value reaches the operand of E.java:432 FileOutputStream.<init>(File)" in rec["why"]
    accept = {CVE: [{"site": site, "decision": "accept", "reason": "the path the fix validates, rebuilt"}]}
    rec = L.operation_placer(paths, None, fixed, CVE, accept)(lift(3))
    assert rec["usable"] and rec["operation_rule"] == "operator accepted" and rec["operation_decision"]["reason"]
    reject = {CVE: [{"site": {**site, "line": "432"}, "decision": "reject", "reason": "the archive's own file"}]}
    rec = L.operation_placer(paths, None, fixed, CVE, reject)(lift(4))
    assert not rec["usable"] and rec["operation_rule"] == "operator rejected" and "the archive's own file" in rec["why"]
    rec = L.operation_placer(paths, None, fixed, CVE, require_flow=False)(lift(5))   # scratch: nobody reviews a target
    assert rec["usable"] and rec["operation_rule"] == "verified; flow not required"
    assert inspect.signature(L.scratch).parameters["make_place"].default is L.scratch_placer
    assert inspect.signature(L.build_entry).parameters["make_place"].default is L.default_placer


def _placed(paths, monkeypatch, operation: str, results: list, *, fixture: str = "", n: int = 1):
    """A lift record whose fixture marks OPERATION ("Type|member|operand"), and whose check in the fixed code finds
    RESULTS (VERIFY_QL's (message, file, line))."""
    monkeypatch.setattr(C, "_db", lambda runner, src: "db")
    monkeypatch.setattr(L, "describe_fixture", lambda runner, db, manifest, out: L.read_description(
        [f"operation|{operation}", "check|File|getCanonicalPath", "check|String|startsWith"]))
    monkeypatch.setattr(L, "verify_operation", lambda runner, case, op, out, checked=None: L.read_verification(results))
    run = f"l-p{n}-lift"
    (paths.runs / run / "contrast").mkdir(parents=True)
    (paths.runs / run / "contrast" / "manifest.json").write_text(json.dumps({"checked": "completePath"}))
    (paths.runs / run / "BaseFixture.java").write_text(fixture)
    return {"lift_run": run, "usable": True, "stage": None, "why": None, "fixture": str(paths.runs / run / "BaseFixture.java")}


ZIP4J = "CVE-2018-1002202"
UNZIP = "src/main/java/net/lingala/zip4j/unzip/Unzip.java"


def test_a_pathname_constructor_is_never_the_offers_operation_even_with_flow(tmp_path, monkeypatch):  # S6-L02, round 4
    """Astra's round-4 replay: the zip4j lift's marked statement without its outer FileOutputStream leaves
    `new File(completePath)`; CodeQL finds the real constructor at Unzip.java:152 with flow from the checked value, and
    round 3's rule froze File(String) as the operation. It reads and writes no file: the lift is unusable, whatever the
    flow, a decision on its site, or scratch's waiver of flow."""
    paths = LwtPaths(repo=REPO_ROOT, data=tmp_path)
    fixed = Case("reference-fixed", "reference", tmp_path, None, (f"{UNZIP}::Unzip.initExtractFile",), (), False)
    found = [("File|<init>|String|fix|check|checked|other", UNZIP, 140),
             ("File|<init>|String|fix|outside|checked|other", UNZIP, 152)]
    accept = {ZIP4J: [{"site": {"file": UNZIP, "line": 152, "callee": "File.<init>", "operand": "String"},
                       "decision": "accept", "reason": "a decision that must not matter"}]}
    for n, place in enumerate((L.operation_placer(paths, None, fixed, ZIP4J, {}),
                               L.operation_placer(paths, None, fixed, ZIP4J, accept),
                               L.operation_placer(paths, None, fixed, ZIP4J, require_flow=False)), 1):
        rec = place(_placed(paths, monkeypatch, "File|<init>|String", found, n=n))
        assert (rec["usable"], rec["stage"], rec.get("operation_rule")) == (False, "operation", None)
        assert rec["why"] == ("the fixture's protected operation File.<init>(String) is an actual call in the fixed "
                              "code, but not one that reads or writes a file (a JDK file stream, reader or writer, a "
                              "Files method, or one of File's changes)")
        check = rec["operation_check"]
        assert check["found"] and check["operation"] is None and check["witness"] is None
        assert [(m["line"], m["file_operation"]) for m in check["matches"]] == [(152, False), (140, False)]
    # the genuine lift: the extraction write, with flow; an actual call that is not a file call never outranks it
    rec = L.operation_placer(paths, None, fixed, ZIP4J, {})(_placed(
        paths, monkeypatch, "FileOutputStream|<init>|File",
        [("FileOutputStream|<init>|File|reached|outside|checked|other", "src/X.java", 9),
         ("FileOutputStream|<init>|File|reached|outside|checked|file", "src/main/java/E.java", 432)], n=4))
    assert rec["usable"] and rec["operation_rule"] == "flow" and rec["operation_check"]["witness"]["line"] == 432
    assert rec["operation_check"]["operation"] == {"type": "FileOutputStream", "member": "<init>", "operand": "File"}


def test_an_accepted_zip4j_site_does_not_cover_a_fixture_that_models_the_replacement_name(tmp_path, monkeypatch):  # S6-L11
    paths = LwtPaths(repo=REPO_ROOT, data=tmp_path)
    fixed = Case("reference-fixed", "reference", tmp_path, None, (f"{UNZIP}::Unzip.initExtractFile",), (), False)
    engine = "src/main/java/net/lingala/zip4j/unzip/UnzipEngine.java"
    found = [("FileOutputStream|<init>|File|reached|outside|other|file", engine, 432)]
    accept = {ZIP4J: [{"site": {"file": engine, "line": 432, "callee": "FileOutputStream.<init>", "operand": "File"},
                       "decision": "accept", "reason": "the extraction write"}]}
    header = "String completePath = outPath + header.getFileName();\n"
    rec = L.operation_placer(paths, None, fixed, ZIP4J, accept)(_placed(
        paths, monkeypatch, "FileOutputStream|<init>|File", found, fixture=header, n=1))
    assert rec["usable"] and rec["operation_rule"] == "operator accepted"
    # the name only in a comment or a literal is no model of it (round 5): the header-name fixture stays accepted
    noted = ("// the header name, not newFileName\n" + header
             + "String why = \"newFileName is null\"; /* newFileName unused */\n")
    rec = L.operation_placer(paths, None, fixed, ZIP4J, accept)(_placed(
        paths, monkeypatch, "FileOutputStream|<init>|File", found, fixture=noted, n=3))
    assert rec["usable"] and rec["operation_rule"] == "operator accepted"
    replacement = "String name = newFileName != null ? newFileName : header.getFileName();\n"
    rec = L.operation_placer(paths, None, fixed, ZIP4J, accept)(_placed(
        paths, monkeypatch, "FileOutputStream|<init>|File", found, fixture=replacement, n=2))
    assert (rec["usable"], rec["stage"], rec["operation_rule"]) == (False, "operation", "no decision")
    assert "does not cover a fixture that models the replacement name newFileName" in rec["why"]
    assert "newFileName" in L.NOT_COVERED[ZIP4J]
    assert "newFileName" in L.DECISIONS.read_text()        # the scope comment the check enforces


def test_an_older_record_without_a_rule_shows_its_saved_operator_review(tmp_path):                       # S6-L09, round 4
    s, paths, _, _ = build(tmp_path, entry("v1"))
    out = L.store(paths, "dev") / "entries" / f"{CVE}-fit1-1" / "summary.json"
    old = json.loads(out.read_text())
    old.pop("operation_rule")                                     # a record from round 2: a review, no rule
    old["operation_review"] = "0 of 1 matching calls lie outside the check: an operator reviews the call sites"
    out.write_text(json.dumps(old))
    text = L.report(paths=paths, batch="dev")
    assert "Operator review: 0 of 1 matching calls lie outside the check: an operator reviews the call sites." in text
    old["operation_rule"] = "no decision"
    out.write_text(json.dumps(old))
    assert "Not accepted (rule: no decision)." in L.report(paths=paths, batch="dev")


def test_the_candidate_table_marks_what_the_operation_check_cannot_match(tmp_path):                    # S6-L12
    import importlib.util
    spec = importlib.util.spec_from_file_location("stage6_operation_candidates",
                                                  REPO_ROOT / "scripts" / "stage6_operation_candidates.py")
    cand = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(cand)
    assert cand.ineligible("receiver", "reference") == "a zero-argument call's receiver"
    assert cand.ineligible("argument", "primitive") == "a primitive argument"
    assert cand.ineligible("argument", "reference") is None
    (tmp_path / "A.java").write_text("class A {\n  void m(File f) {\n    f.mkdirs();\n    new FileOutputStream(f);\n  }\n}\n")
    rows = [{"file": "A.java", "line": 3, "callee": "File.mkdirs", "method": "A.m", "flow": True, "operand_type": "File",
             "operand": "f", "ineligible": "a zero-argument call's receiver"},
            {"file": "A.java", "line": 4, "callee": "FileOutputStream.<init>", "method": "A.m", "flow": True,
             "operand_type": "File", "operand": "f", "ineligible": None}]
    text = cand.render([{"cve": "CVE-1", "checked": "f", "fixed": SimpleNamespace(source=tmp_path),
                         "fix_methods": ["A.java::A.m"], "shown": [], "rows": rows}])
    assert "| `A.java:3` | `File.mkdirs` | `File` | `f` | `A.m` | yes | no: a zero-argument call's receiver |" in text
    assert "| `A.java:4` | `FileOutputStream.<init>` | `File` | `f` | `A.m` | yes | yes |" in text
    assert L.FILE_OPERATION_QL in cand.CANDIDATES_QL.format(fix="", shown="", checked="f",
                                                            file_operation=L.FILE_OPERATION_QL)


def test_the_operator_decisions_file_is_read_by_source_and_site(tmp_path):
    f = tmp_path / "decisions.yaml"
    f.write_text("decisions:\n  CVE-1:\n    - site: {file: src/E.java, line: 9, callee: Files.copy, operand: Path}\n"
                 "      decision: reject\n      reason: >-\n        not the entry's path\n")
    d = L.operation_decisions(f)
    assert L.decision_for(d, "CVE-1", {"file": "src/E.java", "line": 9, "callee": "Files.copy", "operand": "Path"})[
        "reason"] == "not the entry's path"
    assert L.decision_for(d, "CVE-1", {"file": "src/E.java", "line": 10, "callee": "Files.copy", "operand": "Path"}) is None
    assert L.operation_decisions(tmp_path / "none.yaml") == {}
    real = L.operation_decisions()                         # the operator's file in configs/ reads as the loader expects
    assert all({"site", "decision", "reason"} <= set(x) for xs in real.values() for x in xs)


def test_a_lift_without_a_fix_record_is_expanded_only_if_the_fix_methods_are_those_it_saw(tmp_path, monkeypatch):  # S6-L06
    from test_contrast import FIX
    paths = LwtPaths(repo=REPO_ROOT, data=tmp_path)
    _toolchain(tmp_path, monkeypatch)
    monkeypatch.setattr(C, "fix_record", lambda paths, cve, public_only=False: FIX)

    def legacy(saw):
        def lift(cve, *, paths, run_id, public_only, reached):
            s = _lifter({"record": None})(cve, paths=paths, run_id=run_id, public_only=public_only, reached=reached)
            s["provenance"] = {"methods": saw}                  # a lift from before S6-C13: no fix record
            return s
        return lift
    same = [m["where"] for m in FIX["methods"]]
    rec = L.prepare_contrasts(CVE, "l-g1-lift", paths=paths, lift=legacy(same), reached=lambda paths, cve: [])
    assert rec["usable"] and rec["grounded"]
    rec = L.prepare_contrasts(CVE, "l-g2-lift", paths=paths, lift=legacy(["src/Other.java, lines 1-9"]),
                              reached=lambda paths, cve: [])
    assert (rec["usable"], rec["stage"]) == (False, "expand") and "no longer those the lift saw" in rec["why"]
