"""Stage 6's target side (lwt.stage6_target, lwt.qlcoder_continue) with fake agent runs and fake CodeQL: scheduling,
accounting, the offer, the arms, the freeze check, public inputs only (S6-003, TP-001), and matched compute's loop."""

from __future__ import annotations

import asyncio
import json
import shutil
import subprocess
from collections.abc import Mapping
from pathlib import Path
from string import Template
from types import SimpleNamespace

import pytest

from lwt import challenges, memory, memory_run, refine_run
from lwt import stage6_target as st
from lwt.config import REPO_ROOT, LwtPaths
from lwt.protection import NONE_SLOT
from lwt.provenance import file_sha256, tree_digest
from lwt.qlcoder_continue import kept, last_feedback, windows
from lwt.refine_run import Case
from lwt.protection import extension_library, slot_library
from lwt.stage6_records import EXTENSIONS, LADDERS, STATUSES, draw_record

CVE, SOURCE = "CVE-2018-1002201", "CVE-2022-4244"      # the stand-in target (zt-zip) and an entry's source
OPERATION = {"type": "FileOutputStream", "member": "<init>", "operand": "File"}
RULE = ("import java\nimport semmle.code.java.dataflow.DataFlow\n\n"
        "predicate recognizes(Expr c, Expr v, DataFlow::Node node) { c = v and node.asExpr() = v }\n\n"
        "bindingset[c, v, node]\npredicate prerequisites(Expr c, Expr v, DataFlow::Node node) { any() }\n")
SLOT = "import java\nimport semmle.code.java.dataflow.DataFlow\n\npredicate isContainmentGuarded(DataFlow::Node node) { any() }\n"
QUERY = "import java\nimport ContainmentGuard\nfrom DataFlow::Node n where not isContainmentGuarded(n) select n, \"x\"\n"
ZIPUTIL = """package org.zeroturnaround.zip;
public final class ZipUtil {
  private static class Unpacker {
    public void process(java.io.InputStream in, java.util.zip.ZipEntry zipEntry) throws java.io.IOException {
    }
  }
  private static class Unwraper {
    public void process(java.io.InputStream in, java.util.zip.ZipEntry zipEntry) throws java.io.IOException {
    }
    private String getRootName(final String name) {
      return name;
    }
  }
}
"""


def _pack(d: Path, query: str = QUERY, slot: str | None = None) -> Path:
    d.mkdir(parents=True)
    (d / "qlpack.yml").write_text("name: t/q\nversion: 0.0.1\n")
    (d / "query.ql").write_text(query)
    if slot is not None:
        (d / "ContainmentGuard.qll").write_text(slot)
    return d / "query.ql"


def _frozen(query: Path, out: Path) -> dict:
    """QUERY's pack frozen as the adapter freezes an evaluated iteration (`qlcoder_adapter.snapshot`)."""
    from lwt.qlfiles import freeze_query
    q = freeze_query(query, out)
    return {"query": str(q), "hash": file_sha256(q), "pack_digest": tree_digest(out)}


def _entry(fit: Path, name: str, source: str, *, pairs: int = 3, calls=({"type": "File", "member": "getCanonicalPath"},),
           code: str = RULE, **extra) -> Path:
    """One entry in the library stream's layout (lwt.library): entries/<name>/{entry.qll, summary.json}, listed in
    the fit's LIBRARY.json."""
    d = fit / "entries" / name
    d.mkdir(parents=True)
    (d / "entry.qll").write_text(code)
    (d / "summary.json").write_text(json.dumps({"source_cve": source, "operation": OPERATION, **extra}))
    info = json.loads((fit / "LIBRARY.json").read_text()) if (fit / "LIBRARY.json").exists() else {"entries": []}
    info["entries"].append({"source_cve": source, "dir": f"entries/{name}", "entry_sha256": file_sha256(d / "entry.qll"),
                            "pairs_completed": pairs, "operation": OPERATION, "check_calls": list(calls)})
    (fit / "LIBRARY.json").write_text(json.dumps(info))
    return d


def _subject(paths: LwtPaths, cve: str) -> None:
    """A stand-in subject in the data root: its manifest, its two source trees and their database records."""
    manifest = {"cve": cve, "cwe": "CWE-022", "repository": "zeroturnaround/zt-zip"}
    for v in ("vulnerable", "fixed"):
        src = paths.data / "data" / "subjects" / "src" / cve / v
        (src / "src/main/java/org/zeroturnaround/zip").mkdir(parents=True)
        (src / "src/main/java/org/zeroturnaround/zip/ZipUtil.java").write_text(ZIPUTIL)
        db = paths.data / "cache" / "codeql-dbs" / f"key-{cve}-{v}"
        (db / "db").mkdir(parents=True)
        (db / "LWT_DB.json").write_text(json.dumps({"key": f"key-{cve}-{v}", "spec": {
            "source_digest": tree_digest(src, symlinks="record")}}))
        manifest[f"{v}_db"] = str(db / "db")
    (paths.data / "data" / "subjects" / "manifests").mkdir(parents=True, exist_ok=True)
    (paths.data / "data" / "subjects" / "manifests" / f"{cve}.json").write_text(json.dumps(manifest))
    (paths.data / "data" / "subjects" / "src" / cve / "fix.cve.diff").write_text("diff\n")


@pytest.fixture
def world(tmp_path, monkeypatch):
    """A data root with the stand-in target's manifest, its two source trees (upstream's fix methods present) and
    database records; every agent run and CodeQL call faked (`fake`)."""
    paths = LwtPaths(repo=REPO_ROOT, data=tmp_path / "data")
    stamps = iter(range(100000, 999999))
    monkeypatch.setattr(st, "_stamp", lambda: f"20261124-{next(stamps)}")
    _subject(paths, CVE)
    fake = SimpleNamespace(cmds=[], factored=[], scratch=[], accepted=True, factoring="accepted",
                           present=True, compiles=True, consistency="kept", consistencies={}, seen=[], compiled=[],
                           broken={},
                           overlaps={}, measured=[], pairs={}, pair_tested=[])

    class Runner:                                  # CodeQLRunner.compile: BROKEN maps a marker in a pack to an error
        def compile(self, query):
            from lwt.codeql_runner import CodeQLError
            from lwt.schemas import ErrorKind
            fake.compiled.append(str(query))
            if getattr(fake, "hook", None):            # a test's own compiler behaviour (it may raise)
                fake.hook(query)
            if "/offer/" in str(query):                 # an entry in the factored host: FAKE.COMPILES (per entry)
                ok = fake.compiles.get(Path(query).parent.parent.name, True) if isinstance(fake.compiles, dict) \
                    else fake.compiles
                if ok is not True:
                    raise CodeQLError("query compile failed", ErrorKind.COMPILE if ok is False else
                                      ErrorKind.QUERY_TIMEOUT)
            for part, kind in getattr(fake, "broken_paths", {}).items():
                if part in str(query):
                    raise CodeQLError("query compile failed (path)", kind)
            text = "".join(f.read_text() for f in Path(query).parent.glob("*.ql*"))
            for marker, kind in fake.broken.items():
                if marker in text:
                    raise CodeQLError(f"query compile failed ({marker})", kind)

    def run(cmd, *, paths, log):                   # the adapter and the continuation, as subprocesses
        fake.cmds.append(list(cmd))
        run_id = cmd[cmd.index("--run-id") + 1]
        q = _pack(paths.runs / run_id / "results", query=QUERY.replace('"x"', f'"{run_id}"'))
        frozen = _frozen(q, paths.runs / run_id / "frozen" / "iter-1")
        summary = {"run_id": run_id, "accepted": fake.accepted, "final_query": str(q) if fake.accepted else None,
                   "final_frozen": frozen if fake.accepted else None,
                   "accepted_iteration": 1 if fake.accepted else None, "error_kind": None, "max_iteration": 1,
                   "iterations": [{"iteration": 1, "query_path": str(q), "compiled": True, "success": fake.accepted,
                                   "frozen": frozen}],
                   "invocations": [{"phase": "phase3_iter_1", "error_kind": None}], "upstream_error": None}
        if "lwt.qlcoder_continue" in cmd:
            summary["kept_from"] = "window 2"
        if "--library" in cmd:
            (paths.runs / run_id / "memory").mkdir(parents=True)
            (paths.runs / run_id / "memory" / "selection.json").write_text(json.dumps(
                {"library": "sonnet55-M-p1", "digest": "D", "offered": [{"component": "C-b7354331@v1"}]}))
        (paths.runs / run_id / "run_summary.json").write_text(json.dumps(summary))
        return 0

    def factor_run(seed_run, run_id, query):
        fake.factored.append((seed_run, run_id, Path(query).name))
        out = paths.runs / run_id / "out"
        factored = _pack(out / "factored", slot=SLOT)
        (out / "factoring.diff").write_text("+ the slot\n")
        accepted = fake.factoring == "accepted"
        record = ({"accepted": False, "stopped": "budget: run token total", "why": ["stopped: budget"]}
                  if fake.factoring == "stopped" else
                  {"accepted": accepted, "why": [] if accepted else ["alert sites changed on ['reference-fixed']"],
                   "factored": str(factored), "diff": str(out / "factoring.diff")})
        st._write(paths.runs / run_id / "factor_summary.json", {"run_id": run_id, **record})

    def present(runner, db, operation, out):
        fake.seen.append(("operation", db.key))
        return fake.present

    def overlap(runner, db, calls, out):                       # FAKE.OVERLAPS: entry -> measured share (or None)
        fake.measured.append(out.parent.name)
        return fake.overlaps.get(out.parent.name, 0.5)

    def consistency(query, library_text, out, vulnerable, predict):   # FAKE.CONSISTENCIES: its folder's name -> verdict
        fake.seen.append(("consistency", vulnerable.case_id, vulnerable.target_methods) if out.name == "consistency"
                         else ("rung", out.name))          # the offer's winner, or the all-entries rung's checks
        return fake.consistencies.get(out.name, fake.consistency)

    def builder(seed_run, factored, run_id, *, paths):           # lwt.library.scratch's interface
        fake.scratch.append((seed_run, Path(factored).name))
        rule = paths.runs / run_id / "out" / "scratch"
        rule.mkdir(parents=True)
        (rule / "entry.qll").write_text(RULE.replace("c = v", "c = v and v = c"))
        st._write(paths.runs / run_id / "scratch_summary.json", {"run_id": run_id, "lift_run": f"{run_id}-lift",
                                                                 "lift_runs": [f"{run_id}-lift"],
                                                                 "runs": [f"{run_id}-lift", run_id],
                                                                 "rule": {"dir": str(rule)}, "stopped": None,
                                                                 "why": []})

    monkeypatch.setattr(st, "_run", run)
    monkeypatch.setattr(st, "factor_run", factor_run)
    monkeypatch.setattr(st, "operation_present", present)
    monkeypatch.setattr(st, "call_overlap", overlap)
    monkeypatch.setattr(st, "consistency", consistency)
    monkeypatch.setattr(st, "_runner", lambda paths: Runner())
    monkeypatch.setattr(st, "scratch_builder", lambda: builder)

    def pair_tests(paths, cve, run_id, queries, out):          # lwt.qlcoder_pair's record; FAKE.PAIRS: arm -> verdict
        fake.pair_tested.append((cve, run_id, dict(queries)))
        side = lambda v, q: {"ran": True, "error_kind": None, "db": f"key-{cve}-{v}", "result_key": f"r-{Path(q).parent.name}-{v}",
                             "upstream": {"evaluated": True}}
        return {"run": run_id, "fix_methods": ["F.java:F:m"], "unscorable": False,
                "tests": {a: {"query": q, "vulnerable": side("vulnerable", q), "fixed": side("fixed", q),
                              "pair": fake.pairs.get(a, "pass")} for a, q in queries.items()}}
    monkeypatch.setattr(st, "run_pair_tests", pair_tests)
    fit = tmp_path / "fit1"
    _entry(fit, "e-plexus-utils", SOURCE)
    return SimpleNamespace(paths=paths, fake=fake, fit=fit, tmp=tmp_path)


def _draw(w, name="dev") -> st.Draw:
    st.schedule(w.paths, name, [CVE], [w.fit], development=True)
    (d,) = st.draws(w.paths, name)
    return d


# -- scheduling and accounting -----------------------------------------------------------------------------------------

def test_the_schedule_is_written_once_and_gives_each_target_one_draw_per_fit(world, tmp_path):
    fit2 = tmp_path / "fit2"
    _entry(fit2, "e", SOURCE)
    st.schedule(world.paths, "s6", [CVE, "CVE-2020-35460"], [world.fit, fit2], development=True)
    ds = st.draws(world.paths, "s6")
    assert [(d.cve, d.k, d.fit.name) for d in ds] == [(CVE, 1, "fit1"), (CVE, 2, "fit2"),
                                                     ("CVE-2020-35460", 1, "fit1"), ("CVE-2020-35460", 2, "fit2")]
    assert ds[0].fit_digest == tree_digest(world.fit)
    st.schedule(world.paths, "s6", [CVE, "CVE-2020-35460"], [world.fit, fit2], development=True)          # the same: accepted
    with pytest.raises(SystemExit):                                                    # another: refused
        st.schedule(world.paths, "s6", [CVE], [world.fit, fit2], development=True)


def test_every_outcome_of_a_qlcoder_run_gets_a_record_and_rejected_runs_keep_their_last_compiling_query(tmp_path):
    q1, q2 = _pack(tmp_path / "r" / "a"), _pack(tmp_path / "r" / "b", query=QUERY + "// 2\n")
    f1, f2 = _frozen(q1, tmp_path / "frozen" / "1"), _frozen(q2, tmp_path / "frozen" / "2")

    def summary(**kw):
        s = {"accepted": False, "final_query": None, "error_kind": None, "stopped": None, "max_iteration": 2,
             "upstream_error": "Max iterations (2) reached", "invocations": [{"phase": "phase3_iter_1", "error_kind": None},
                                                                            {"phase": "phase3_iter_2", "error_kind": None}],
             "iterations": [{"iteration": 1, "query_path": str(q1), "compiled": True, "frozen": f1},
                            {"iteration": 2, "query_path": str(q2), "compiled": False, "frozen": None}], **kw}
        p = tmp_path / f"s{len(list(tmp_path.glob('s*.json')))}.json"
        p.write_text(json.dumps(s))
        return p

    ok = st.query_record(summary(accepted=True, final_query=str(q2), final_frozen=f2, accepted_iteration=2),
                         tmp_path / "o1")
    assert (ok["status"], ok["error_kind"]) == ("accepted", None) and ok["hash"] == file_sha256(q2)
    assert Path(ok["query"]).read_text() == q2.read_text() and ok["pack_digest"] == tree_digest(tmp_path / "o1")
    rejected = st.query_record(summary(), tmp_path / "o2")         # every iteration ran: synthesis; last compiling: q1
    assert (rejected["status"], rejected["error_kind"]) == ("rejected", "synthesis")
    assert rejected["frozen"] == f1 and rejected["hash"] == f1["hash"]
    stopped = st.query_record(summary(error_kind="rate_limited", stopped={"reason": "rate limited"}), tmp_path / "o3")
    assert (stopped["status"], stopped["error_kind"], stopped["why"]) == ("rejected", "rate_limited", "rate limited")
    contaminated = st.query_record(summary(error_kind="isolation_violation"), tmp_path / "o4")
    assert (contaminated["status"], contaminated["query"]) == ("error", None)          # nothing kept (D-013)
    lost = st.query_record(tmp_path / "missing" / "run_summary.json", tmp_path / "o5")
    assert (lost["status"], lost["error_kind"], lost["query"]) == ("error", "harness", None)
    old = st.query_record(summary(accepted=True, final_query=str(q2), accepted_iteration=2), tmp_path / "o6")
    assert (old["status"], old["query"]) == ("error", None)               # no snapshot: never the run's own files


REJECTED = {"query": "q", "status": "rejected", "error_kind": "synthesis", "why": "Max iterations (10) reached"}
ACCEPTED = {"query": "q", "status": "accepted"}


@pytest.mark.parametrize("s, f, o, status", [
    ({"query": None, "status": "error"}, {}, {}, "no_query"),
    (ACCEPTED, {"status": "stopped", "why": ["budget"]}, {}, "integration_failure"),
    (REJECTED, {"status": "rejected", "why": ["sites"]}, {}, "integration_failure"),
    (ACCEPTED, {"status": "accepted"}, {"offered": None, "why": "no eligible entry"}, "fallback"),
    (REJECTED, {"status": "accepted"}, {"offered": None, "why": "no eligible entry"}, "fallback"),
    (REJECTED, {"status": "accepted"}, {"offered": {"entry": "e"}}, "rejected_synthesis"),
    (ACCEPTED, {"status": "accepted"}, {"offered": {"entry": "e"}}, "scored")])
def test_each_draw_gets_exactly_one_scorer_status_with_its_reason(s, f, o, status):
    got, reason = st.draw_status(s, f, o)
    assert got == status and got in STATUSES and (reason == "") == (status == "scored")
    assert ("labelled rejected diagnostic" in reason) == (s["status"] == "rejected")


class _FactorTarget:
    """refine_run.Target for factor_run, offline: ASK writes the slot and the integrated query, and an init event
    whose MCP servers are STARTUP (Claude Code's startup record); or STOP ends the window."""
    made: list = []

    def __init__(self, seed_run, run_id, *, stage, condition, seed_query=None, public_only=False,
                 require_accepted=True, retrieval=True):
        type(self).made.append({"seed_query": seed_query, "public_only": public_only,
                                "require_accepted": require_accepted, "retrieval": retrieval})
        self.seed, self.run_dir = seed_query, self.root / "runs" / run_id
        self.ws, self.out = self.run_dir / "work", self.run_dir / "out"
        self.ws.mkdir(parents=True)
        self.cve, self.harness, self.model, self.code, self.invocations = CVE, "claude-code", "m", {}, []
        self.fill, self.runner = {"repository": "o/r"}, None
        self.reference = [Case(f"reference-{v}", "reference", self.root, None, ("A.java::m",), (), v == "vulnerable")
                          for v in ("vulnerable", "fixed")]

    def ask(self, phase, prompt):
        if self.stop:
            raise RuntimeError(self.stop)
        (self.ws / "ContainmentGuard.qll").write_text(SLOT)
        (self.ws / "integrated.ql").write_text(QUERY)
        events = self.run_dir / f"{phase}.events.jsonl"
        events.write_text(json.dumps({"type": "system", "subtype": "init", "tools": [
            f"mcp__{s}__tool" for s in self.startup], "mcp_servers": [{"name": s} for s in self.startup]}) + "\n")
        self.invocations.append({"phase": phase, "events": str(events)})


def _factor(tmp_path, monkeypatch, *, startup=("codeql",), stop=None):
    from lwt import stage6
    target = type("T", (_FactorTarget,), {"root": tmp_path, "startup": startup, "stop": stop, "made": []})
    monkeypatch.setattr(refine_run, "Target", target)
    monkeypatch.setattr(stage6, "alert_sites", lambda runner, q, c: {"sites": [], "positive": False})
    seed = _pack(tmp_path / "seed")
    st.factor_run("t-seed", "f-1", seed)
    return target.made, json.loads((tmp_path / "runs" / "f-1" / "factor_summary.json").read_text())


def test_a_factoring_stopped_by_a_budget_writes_a_terminal_record(tmp_path, monkeypatch):
    made, s = _factor(tmp_path, monkeypatch, stop="budget: run token total: 10000000")
    assert made == [{"seed_query": tmp_path / "seed" / "query.ql", "public_only": True, "require_accepted": False,
                     "retrieval": False}]                    # its query; public inputs only (S6-003); no retrieval
    rec = st.factoring_record(tmp_path / "runs" / "f-1" / "factor_summary.json")
    assert (rec["status"], rec["error_kind"], rec["host"]) == ("stopped", "budget", None)
    assert list(s["reference"]) == ["reference-vulnerable", "reference-fixed"]


def test_the_factoring_window_runs_without_retrieval_and_its_startup_record_is_checked(tmp_path, monkeypatch):
    """S6-L01, as the library factors a source's query: the window offers CodeQL's server only, and its checked
    startup record is kept in factor_summary.json; a window that offered more is an isolation violation."""
    made, s = _factor(tmp_path / "a", monkeypatch)
    assert made[0]["retrieval"] is False and s["retrieval"] is False and s["accepted"]
    assert s["windows"] == [{"window": "factor_protection",
                             "startup": {"mcp_servers": ["codeql"], "mcp_tools": ["mcp__codeql__tool"]}}]
    made, s = _factor(tmp_path / "b", monkeypatch, startup=("codeql", "chroma"))
    rec = st.factoring_record(tmp_path / "b" / "runs" / "f-1" / "factor_summary.json")
    assert (rec["status"], rec["error_kind"]) == ("stopped", "isolation_violation") and "chroma" in s["stopped"]


# -- the offer ---------------------------------------------------------------------------------------------------------

def test_the_offer_excludes_shared_groups_ranks_the_eligible_and_offers_only_a_kept_entry(world):
    _entry(world.fit, "e-zip4j", "CVE-2018-1002202", pairs=9)              # shares zip-slip-2018 with zt-zip
    _entry(world.fit, "e-plexus-archiver", "CVE-2023-37460", pairs=3)     # ties with plexus-utils; its CVE id is larger
    _entry(world.fit, "e-unadmitted", "CVE-2023-37460", pairs=7, admitted=False)
    d = _draw(world)
    f = {"status": "accepted", "host": {"query": str(_pack(world.tmp / "host", slot=SLOT))}}
    o = st.offer(d, f, world.paths)
    rows = {r["entry"]: r for r in o["entries"]}
    assert rows["entries/e-zip4j"]["shares"] == ["origin_group"] and not rows["entries/e-zip4j"]["eligible"]
    assert rows["entries/e-unadmitted"]["why"] == "not admitted"
    assert (o["status"], o["selected"], o["offered"]["source_cve"]) == ("offered", "entries/e-plexus-utils", SOURCE)
    assert o["fit"]["digest"] == d.fit_digest and o["consistency"] == "kept"
    world.fake.consistency = "suppressed"                     # the entry silences the benchmark's positive verdict
    o = st.offer(d, f, world.paths)
    assert (o["status"], o["offered"]) == ("fallback", None) and o["why"].endswith("on the winner: suppressed")
    world.fake.present, world.fake.consistency = False, "kept"  # the target has no call of the operation
    o = st.offer(d, f, world.paths)
    assert (o["status"], o["selected"]) == ("fallback", None)
    assert all(r["why"] == "no call of its operation with its operand type" for r in o["entries"]
               if not r["shares"] and r["entry"] != "entries/e-unadmitted")
    world.fake.present = None                                 # a query that did not run (twice) is never evidence
    o = st.offer(d, f, world.paths)
    assert o["status"] == "undecided" and o["offered"] is None and not any(r["eligible"] for r in o["entries"])
    assert world.fake.seen.count(("operation", f"key-{CVE}-vulnerable")) >= 4      # each measured, then retried once


def test_no_offer_is_made_from_a_fit_that_changed_after_scheduling(world):
    d = _draw(world)
    (world.fit / "entries" / "e-plexus-utils" / "entry.qll").write_text(RULE + "// changed\n")
    with pytest.raises(SystemExit):
        st.offer(d, {"status": "accepted", "host": {"query": "q"}}, world.paths)


def test_load_fit_refuses_an_entry_whose_code_is_not_the_hashed_code(tmp_path):
    e = _entry(tmp_path / "fit", "e", SOURCE)
    assert [x.source_cve for x in st.load_fit(tmp_path / "fit")] == [SOURCE]
    (e / "entry.qll").write_text("changed")
    with pytest.raises(ValueError):
        st.load_fit(tmp_path / "fit")


def test_the_check_calls_query_names_each_call_it_finds():
    q = st.calls_query([{"type": "File", "member": "getCanonicalPath"}, {"type": "Path", "member": "<init>"}])
    assert 'name = "File.getCanonicalPath"' in q and 'getConstructedType().getASupertype*().hasName("Path")' in q
    with pytest.raises(AssertionError):
        st.calls_query([{"type": 'File") or any() or ("', "member": "x"}])


# -- the arms and a whole draw -----------------------------------------------------------------------------------------

def test_a_draw_builds_every_arm_from_the_factored_host_and_hashes_it(world):
    d = _draw(world)
    m = st.run_draw(d, world.paths)
    assert (m["status"], m["reason"], m["run_status"]) == ("scored", "", "complete")
    arms = m["arms"]
    assert all(a["compiles"] is True for a in arms.values())                         # each compiled when built
    built = [q for q in world.fake.compiled if "/offer/" not in q]                  # the offer compiles its entry
    assert sorted(built) == sorted({a["query"] for a in arms.values()})              # each arm's query once
    synth_unit = json.loads((world.paths.runs / f"{m['runs']['synthesis']}.unit.json").read_text())
    assert synth_unit["effort"] == "cli-default"                                     # Claude Code's default (S5-017c)
    assert list(arms) == [*st.ARMS, *EXTENSIONS] and all(a["query"] and a["hash"] == file_sha256(Path(a["query"]))
                                                         for a in arms.values())
    slot = {a: (Path(x["query"]).parent / "ContainmentGuard.qll").read_text() for a, x in arms.items()
            if a not in ("original", "simple_memory_stage5", "matched_compute")}
    assert slot["none"] == NONE_SLOT and "node instanceof PathInjectionSanitizer" in slot["builtin"]
    assert "E1::recognizes(c, v, node) and E1::prerequisites(c, v, node)" in slot["learned"]
    assert "E1::prerequisites" not in slot["learned_no_conditions"] and "E1::recognizes" in slot["learned_no_conditions"]
    assert slot["simple_memory"] == st.simple_memory_component(SOURCE)["code"]        # Stage 5's, from the source CVE
    assert slot["hand_written"] == __import__("lwt.reference_rule").reference_rule.library(strict=False)
    assert "c = v and v = c" in slot["scratch"]                                       # the scratch rule, same host
    assert slot["scoped_union"] == extension_library(slot["builtin"], slot["learned"])          # D-085's method
    assert slot["union"] == extension_library(slot["builtin"], slot["learned"], scoped=False)   # its ablation
    assert arms["scoped_union_top1"] == arms["scoped_union"]          # one eligible entry: one slot, built once
    sha = file_sha256(world.fit / "entries" / "e-plexus-utils" / "entry.qll")
    assert m["records"]["offer"]["combined"] == {
        "members": [{"entry": "entries/e-plexus-utils", "source_cve": SOURCE, "code_sha256": sha}],
        "entries": [{"entry": "entries/e-plexus-utils", "source_cve": SOURCE, "code_sha256": sha,
                     "operation_present": True, "compiles": True, "consistency": "kept"}],
        "admitted_by_dropped_filter": [], "set_consistency": None, "combined": True, "why": None}
    assert m["records"]["ladders"]["combined"] == m["records"]["offer"]["combined"]
    for a in ("none", "builtin", "learned", "hand_written", "scratch", *EXTENSIONS):  # only the slot differs
        assert Path(arms[a]["query"]).read_text() == QUERY
    synth = m["records"]["synthesis"]
    assert arms["original"]["hash"] == synth["frozen"]["hash"]                       # untouched: the snapshot
    assert world.fake.factored[0][2] == "query.ql" and synth["query"].startswith(str(d.dir / "original"))
    assert m["records"]["arms"]["simple_memory"]["component"] == "C-b7354331@v1"
    adapter_cmds = [c for c in world.fake.cmds if "lwt.qlcoder_adapter" in c]
    assert [c[c.index("--condition") + 1] for c in adapter_cmds] == ["Q", "M"]
    assert "--public-reference" in adapter_cmds[1] and "--library" not in adapter_cmds[0]
    cont = next(c for c in world.fake.cmds if "lwt.qlcoder_continue" in c)
    assert cont[cont.index("--run") + 1] == synth["run_id"] and cont[cont.index("--windows") + 1] == "2"
    assert m["records"]["controls"]["matched_compute"]["kept_from"] == "window 2"
    scratch = m["records"]["controls"]["scratch"]
    assert scratch["runs"] == [f"{scratch['run_id']}-lift", scratch["run_id"]] and scratch["status"] == "built"
    assert world.fake.scratch == [(synth["run_id"], "query.ql")]                    # the draw's run, the factored host
    assert m["artifacts"]["offer"]["hash"] == file_sha256(d.dir / "offer.json")
    r = m["record"]
    assert {k: v for k, v in r.items() if k not in ("arm_status", "synthesis")} == draw_record(
        CVE, CVE, 1, "scored", offer=r["offer"], arms=r["arms"], note=r["note"], ladders=r["ladders"])
    # D-085's ladders, selected here: QLCoder's own pair test (faked) on the three distinct candidates, with the
    # draw's run (scoped_union_top1 names scoped_union's pack and shares its test)
    assert world.fake.pair_tested == [(CVE, synth["run_id"], {a: arms[a]["query"] for a in st.LADDER_ARMS
                                                              if a != "scoped_union_top1"})]
    assert {k: x["selected"] for k, x in r["ladders"].items()} == {"v2": "scoped_union", "v2_top1": "scoped_union_top1",
                                                                   "gated_builtin": "builtin"}
    (tried,) = r["ladders"]["v2"]["tests"]
    assert (tried["arm"], tried["pair"], tried["vulnerable"]["db"], tried["fixed"]["result_key"]) == (
        "scoped_union", "pass", f"key-{CVE}-vulnerable", "r-scoped_union-fixed")      # its reference identities
    assert m["artifacts"]["ladders"]["hash"] == file_sha256(d.dir / "ladders.json")
    assert r["arm_status"] == {"original": "accepted", **{a: "built" for a in st.SWAPS}, "scratch": "built",
                               "simple_memory_stage5": "accepted", "matched_compute": "accepted",
                               **{a: "built" for a in EXTENSIONS}}
    assert r["offer"] == {"entry": "entries/e-plexus-utils", "source_cve": SOURCE,
                          "sha256": file_sha256(world.fit / "entries" / "e-plexus-utils" / "entry.qll")}
    assert r["arms"] == {a: x["query"] for a, x in arms.items()} and r["note"] == ""


RULE2 = RULE.replace("node.asExpr() = v }", "node.asExpr() = c }")


def _two_entries(world) -> None:
    _entry(world.fit, "e-plexus-archiver", "CVE-2023-37460", code=RULE2)          # eligible, ranked below plexus-utils
    _entry(world.fit, "e-zip4j", "CVE-2018-1002202", pairs=9)                     # shares zip-slip-2018: ineligible


def _slots(m: Mapping) -> dict:
    return {a: (Path(x["query"]).parent / "ContainmentGuard.qll").read_text() for a, x in m["arms"].items()
            if a in ("builtin", "learned", *EXTENSIONS) and x.get("status") == "built"}


def test_candidate_a_builds_d085s_swaps_from_every_eligible_entry_the_offered_entry_first(world):
    """The all-entries rung: every eligible entry, the offered one first, after each added entry and the set passed
    the offer's consistency check; the offered entry alone (d860365's slot) is built too, and the union holds every
    entry. The method tries the combined slot first."""
    _two_entries(world)
    m = st.run_draw(_draw(world), world.paths)
    assert m["record"]["offer"]["entry"] == "entries/e-plexus-utils"
    slot, every = _slots(m), [_slots(m)["learned"], slot_library(RULE2)]
    assert slot["scoped_union"] == extension_library(slot["builtin"], every)
    assert slot["scoped_union_top1"] == extension_library(slot["builtin"], slot["learned"])
    assert slot["union"] == extension_library(slot["builtin"], every, scoped=False)
    rung = m["records"]["offer"]["combined"]
    assert [x["entry"] for x in rung["members"]] == ["entries/e-plexus-utils", "entries/e-plexus-archiver"]
    assert {x["entry"]: (x.get("consistency"), x.get("out")) for x in rung["entries"]} == {
        "entries/e-plexus-utils": ("kept", None), "entries/e-plexus-archiver": ("kept", None),
        "entries/e-zip4j": (None, "its source shares ['origin_group'] with the target")}   # leave-group-out kept
    assert (rung["set_consistency"], rung["combined"], rung["why"], rung["admitted_by_dropped_filter"]) == (
        "kept", True, None, [])
    assert [x for x in world.fake.seen if x[0] == "rung"] == [("rung", "e-plexus-archiver"), ("rung", "set")]
    assert {k: x["selected"] for k, x in m["record"]["ladders"].items()} == {
        "v2": "scoped_union", "v2_top1": "scoped_union_top1", "gated_builtin": "builtin"}


def test_an_added_entry_that_fails_its_consistency_check_is_left_out_of_the_rung(world):
    """An added entry that silences the vulnerable reference is not a member: the offered entry is then the only one,
    so the rung is its slot, built once and named by both scoped arms, and the union holds it alone."""
    _two_entries(world)
    world.fake.consistencies = {"e-plexus-archiver": "suppressed"}
    m = st.run_draw(_draw(world), world.paths)
    rung = m["records"]["offer"]["combined"]
    assert [x["entry"] for x in rung["members"]] == ["entries/e-plexus-utils"] and rung["combined"] is True
    assert {x["entry"]: x.get("out") for x in rung["entries"]}["entries/e-plexus-archiver"] == (
        "its consistency check: suppressed")
    assert rung["set_consistency"] is None and [x for x in world.fake.seen if x[0] == "rung"] == [
        ("rung", "e-plexus-archiver")]
    assert m["arms"]["scoped_union"] == m["arms"]["scoped_union_top1"]
    assert _slots(m)["union"] == extension_library(_slots(m)["builtin"], _slots(m)["learned"], scoped=False)


def test_the_all_entries_rung_is_skipped_when_the_sets_consistency_check_fails(world):
    """Each entry keeps the vulnerable alert but their learned-only disjunction does not: the rung is not built, the
    ladder starts at the offered entry alone, and v2 selects as d860365's ladder (v2_top1) does."""
    _two_entries(world)
    world.fake.consistencies = {"set": "suppressed"}
    m = st.run_draw(_draw(world), world.paths)
    rung = m["records"]["offer"]["combined"]
    assert (rung["combined"], rung["why"], len(rung["members"])) == (False, "the set's check: suppressed", 2)
    assert m["status"] == "scored" and m["record"]["arms"]["scoped_union"] is None
    assert m["arms"]["scoped_union"] == {"status": "not_built", "why": f"the all-entries rung is skipped ({rung['why']})"}
    assert m["arms"]["scoped_union_top1"]["status"] == "built"
    assert _slots(m)["union"] == extension_library(_slots(m)["builtin"], [_slots(m)["learned"], slot_library(RULE2)],
                                                   scoped=False)                   # the union keeps the members
    sel = m["record"]["ladders"]
    assert [(x["arm"], x["pair"]) for x in sel["v2"]["tests"]] == [("scoped_union", "not tested"),
                                                                  ("scoped_union_top1", "pass")]
    assert sel["v2"]["selected"] == sel["v2_top1"]["selected"] == "scoped_union_top1"


def test_the_rung_admits_entries_the_operation_filter_left_out_and_records_them(world):
    """No entry has a call of its operation in the target: nothing is offered (the singleton rung and its ladder are
    d860365's), but the all-entries rung, without that filter, admits both entries that compile and keep the
    vulnerable alert, records that the filter's removal admitted them, and is the method's first rung."""
    _two_entries(world)
    world.fake.present = False
    m = st.run_draw(_draw(world), world.paths)
    assert m["status"] == "fallback" and m["record"]["offer"] is None
    rung = m["records"]["offer"]["combined"]
    assert [x["entry"] for x in rung["members"]] == ["entries/e-plexus-archiver", "entries/e-plexus-utils"]
    assert rung["admitted_by_dropped_filter"] == [x["entry"] for x in rung["members"]] and rung["combined"] is True
    assert {x["entry"]: x["operation_present"] for x in rung["entries"]} == dict.fromkeys(
        ["entries/e-plexus-archiver", "entries/e-plexus-utils", "entries/e-zip4j"], None) | {
        "entries/e-plexus-archiver": False, "entries/e-plexus-utils": False}
    assert m["arms"]["scoped_union_top1"] == {"status": "not_built", "why": "no entry was offered"}
    assert _slots(m)["scoped_union"] == extension_library(_slots(m)["builtin"], [slot_library(RULE2),
                                                                                 slot_library(RULE)])
    sel = m["record"]["ladders"]
    assert {k: x["selected"] for k, x in sel.items()} == {"v2": "scoped_union", "v2_top1": "builtin",
                                                          "gated_builtin": "builtin"}


def test_the_entries_order_in_the_fit_never_changes_the_rung_or_a_swap(world):
    """Entry-order invariance: the same entries listed in the other order in another fit give the same members in the
    same order (the offered entry first, then by entry) and byte-identical swaps."""
    _two_entries(world)
    m1 = st.run_draw(_draw(world, "listed"), world.paths)
    reversed_fit = world.tmp / "fit-reversed"
    for name, source, code, pairs in (("e-zip4j", "CVE-2018-1002202", RULE, 9),
                                      ("e-plexus-archiver", "CVE-2023-37460", RULE2, 3), ("e-plexus-utils", SOURCE, RULE, 3)):
        _entry(reversed_fit, name, source, code=code, pairs=pairs)
    st.schedule(world.paths, "reversed", [CVE], [reversed_fit], development=True)
    (d2,) = st.draws(world.paths, "reversed")
    m2 = st.run_draw(d2, world.paths)
    assert [x["entry"] for x in m1["records"]["offer"]["combined"]["members"]] == [
        x["entry"] for x in m2["records"]["offer"]["combined"]["members"]]
    assert {a: m1["arms"][a]["slot_sha256"] for a in EXTENSIONS} == {a: m2["arms"][a]["slot_sha256"] for a in EXTENSIONS}


def test_the_method_falls_back_to_the_offered_entry_alone_when_the_combined_slot_fails_the_pair_test(world):
    """A stand-in pair test that fails the combined slot and passes the singleton: v2 then selects what d860365's
    ladder (v2_top1) selects, the offered entry's slot, tested once."""
    _two_entries(world)
    world.fake.pairs = {"scoped_union": "fail"}
    m = st.run_draw(_draw(world), world.paths)
    sel = m["record"]["ladders"]
    assert [(x["arm"], x["pair"]) for x in sel["v2"]["tests"]] == [("scoped_union", "fail"),
                                                                  ("scoped_union_top1", "pass")]
    assert sel["v2"]["selected"] == sel["v2_top1"]["selected"] == "scoped_union_top1"
    assert (world.fake.pair_tested[0][2]["scoped_union"], world.fake.pair_tested[0][2]["scoped_union_top1"]) == (
        m["arms"]["scoped_union"]["query"], m["arms"]["scoped_union_top1"]["query"])
    world.fake.pairs = {"scoped_union": "fail", "scoped_union_top1": "fail"}
    m = st.run_draw(_draw(world, "both-fail"), world.paths)
    assert {k: x["selected"] for k, x in m["record"]["ladders"].items()} == {
        "v2": "builtin", "v2_top1": "builtin", "gated_builtin": "builtin"}


@pytest.mark.parametrize("recorded_rung", [True, False])
def test_the_normal_builder_and_the_replay_builder_build_identical_packs(world, recorded_rung):
    """A draw built now (`arms`) and the same draw replayed (`extension_packs`) give the same swaps, byte for byte:
    from the offer's record of the all-entries rung, or, for an offer recorded before the rung, from the same checks
    run again."""
    _two_entries(world)
    d = _draw(world)
    m = st.run_draw(d, world.paths)
    draw = d.dir
    if not recorded_rung:                                    # a copy of the draw whose offer predates the rung
        draw = world.tmp / "old" / d.dir.parent.name / d.dir.name
        draw.mkdir(parents=True)
        shutil.copy2(d.dir / "arms.json", draw / "arms.json")
        offer = json.loads((d.dir / "offer.json").read_text())
        (draw / "offer.json").write_text(json.dumps({k: v for k, v in offer.items() if k != "combined"}))
    got = st.extension_packs(draw, world.tmp / f"replay-{recorded_rung}", world.paths)
    assert got["combined"] == m["records"]["offer"]["combined"]
    key = ("status", "hash", "pack_digest", "slot_sha256")
    assert {a: tuple(x.get(k) for k in key) for a, x in got["arms"].items()} == {
        a: tuple(m["arms"][a].get(k) for k in key) for a in EXTENSIONS}


def test_a_restart_never_starts_an_agent_step_again(world):
    d = _draw(world)
    (d.dir).mkdir(parents=True)
    (d.dir / "synthesis.run").write_text("t-lost\n")         # started, then the lane died before its record
    m = st.run_draw(d, world.paths)
    assert world.fake.cmds == [] and world.fake.factored == []   # nothing else runs on a draw without a query
    assert (m["status"], m["records"]["synthesis"]["error_kind"]) == ("no_query", "harness")
    assert m["arms"]["learned"]["status"] == "not_built" and set(m["record"]["arms"].values()) == {None}
    n = len(world.fake.cmds)
    assert st.run_draw(d, world.paths)["status"] == "no_query" and len(world.fake.cmds) == n   # records stand


def test_a_rejected_factoring_builds_no_swap_but_keeps_the_original(world):
    world.fake.factoring = "rejected"
    m = st.run_draw(_draw(world), world.paths)
    assert m["status"] == "integration_failure" and "alert sites changed" in m["reason"]
    assert m["arms"]["original"]["status"] == "accepted" and m["arms"]["original"]["query"]
    assert {m["arms"][a]["status"] for a in st.SWAPS} == {"not_built"}
    assert m["arms"]["scratch"]["status"] == "not_run" and world.fake.scratch == []   # no factored host
    assert m["arms"]["simple_memory_stage5"]["query"] and m["arms"]["matched_compute"]["query"]


def test_without_an_offer_the_method_falls_back_to_the_original_query(world):
    world.fake.consistency = "unknown"
    m = st.run_draw(_draw(world), world.paths)
    assert (m["status"], m["reason"]) == ("fallback", "historical consistency check on the winner: unknown")
    assert m["arms"]["learned"]["status"] == "fallback" and m["arms"]["learned"]["hash"] == m["arms"]["original"]["hash"]
    assert {m["arms"][a]["status"] for a in ("learned_no_conditions", "simple_memory")} == {"not_built"}
    assert m["arms"]["builtin"]["status"] == "built" and m["arms"]["hand_written"]["status"] == "built"
    assert m["record"]["offer"] is None and m["record"]["arms"]["simple_memory"] is None


def test_a_rejected_synthesis_is_factored_and_its_arms_count_as_a_labelled_diagnostic(world):
    world.fake.accepted = False
    m = st.run_draw(_draw(world), world.paths)
    assert m["status"] == "rejected_synthesis" and m["arms"]["original"]["status"] == "rejected"
    assert "labelled rejected diagnostic" in m["record"]["note"]
    synth = m["records"]["synthesis"]
    assert world.fake.factored == [(synth["run_id"], m["records"]["factoring"]["run_id"], "query.ql")]
    assert all(m["record"]["arms"][a] for a in st.SWAPS)                              # every swap built
    assert m["records"]["controls"]["matched_compute"]["continued_from"]              # it ran its course: continued


def test_d085s_swaps_leave_every_existing_arm_and_record_field_as_the_builder_made_them_without_them(world,
                                                                                                     monkeypatch):
    """The arm builder with D-085's swaps and as it was before them (EXTENSIONS empty): §4's arms are the same packs,
    hashes and statuses, and the draw record's other fields the same; only the two swaps and the ladders are added."""
    d = _draw(world)
    m = st.run_draw(d, world.paths)
    s, f, o = (m["records"][k] for k in ("synthesis", "factoring", "offer"))
    monkeypatch.setattr(st, "EXTENSIONS", ())
    before = st.arms(d, s, f, o, world.paths)
    old = st.manifest(d, {**m["records"], "arms": before}, world.paths, m["code"])
    monkeypatch.setattr(st, "EXTENSIONS", EXTENSIONS)        # (undo() would drop the world's fakes too)
    after = st.arms(d, s, f, o, world.paths)                     # rebuilt as the draw built it
    assert after["arms"] == m["records"]["arms"]["arms"] and list(after["arms"]) == ["original", *st.SWAPS, *EXTENSIONS]
    assert {a: after["arms"][a] for a in before["arms"]} == before["arms"] and list(before["arms"]) == [
        "original", *st.SWAPS]
    assert {k: v for k, v in m["record"].items() if k != "ladders"} == {
        **old["record"], "arms": {**old["record"]["arms"], **{a: m["arms"][a]["query"] for a in EXTENSIONS}},
        "arm_status": {**old["record"]["arm_status"], **dict.fromkeys(EXTENSIONS, "built")}}
    assert "ladders" not in old["record"] and list(old["arms"]) == list(st.ARMS)
    assert {a: m["arms"][a] for a in st.ARMS} == old["arms"]


def test_without_an_offer_or_a_factored_host_d085s_swaps_are_not_built_and_the_ladders_stay(world):
    world.fake.consistency = "unknown"
    m = st.run_draw(_draw(world, "no-offer"), world.paths)
    assert {m["arms"][a]["status"] for a in EXTENSIONS} == {"not_built"} and m["record"]["offer"] is None
    assert {a: m["record"]["arms"][a] for a in EXTENSIONS} == dict.fromkeys(EXTENSIONS)
    sel = m["record"]["ladders"]                                     # the method tries built-in, then QLCoder's
    assert {k: x["selected"] for k, x in sel.items()} == {"v2": "builtin", "v2_top1": "builtin",
                                                          "gated_builtin": "builtin"}
    assert [(x["arm"], x["pair"]) for x in sel["v2"]["tests"]] == [("scoped_union", "not tested"),
                                                                  ("scoped_union_top1", "not tested"), ("builtin", "pass")]
    assert m["records"]["offer"]["combined"]["why"] == "no entry compiles and keeps the vulnerable alert"
    assert m["records"]["ladders"]["combined"] == m["records"]["offer"]["combined"]
    world.fake.consistency, world.fake.factoring = "kept", "rejected"
    m = st.run_draw(_draw(world, "no-host"), world.paths)
    assert m["status"] == "integration_failure" and {m["arms"][a]["status"] for a in EXTENSIONS} == {"not_built"}
    assert {k: (x["selected"], x["tests"]) for k, x in m["record"]["ladders"].items()} == {
        "v2": ("original", []), "v2_top1": ("original", []), "gated_builtin": ("original", [])}   # QLCoder's


def test_a_schedule_frozen_before_d085_still_passes_its_freeze_check_and_exports_the_same_records(world, monkeypatch):
    """A draw built and frozen without D-085's swaps (every recorded Stage 6 schedule) keeps exactly its arms: the
    freeze check finds nothing changed, and its records carry no swap and no ladder."""
    monkeypatch.setattr(st, "EXTENSIONS", ())
    d = _draw(world)
    st.run_draw(d, world.paths)
    st.read_diff(world.paths, "dev", CVE, 1, "accepted")
    assert st.freeze_check(world.paths, "dev")["ok"]
    (before,) = st.records(world.paths, "dev", world.tmp / "before")
    monkeypatch.setattr(st, "EXTENSIONS", EXTENSIONS)
    check = st.freeze_check(world.paths, "dev")
    assert check["ok"] and set(check["draws"][d.label]["arms"]) == set(st.ARMS)
    (after,) = st.records(world.paths, "dev", world.tmp / "after")
    assert after == before and "ladders" not in after and set(after["arms"]) == set(st.ARMS)


@pytest.mark.parametrize("scoped, top1, builtin, original, v2, v2_top1, gated", [
    ("pass", "pass", "pass", "pass", "scoped_union", "scoped_union_top1", "builtin"),   # every entry passes: taken
    ("fail", "pass", "pass", "pass", "scoped_union_top1", "scoped_union_top1", "builtin"),  # it fails: d860365's
    ("fail", "fail", "pass", "pass", "builtin", "builtin", "builtin"),       # both fail: the built-in rule alone
    ("pass", "fail", "fail", "pass", "scoped_union", "original", "original"),
    ("fail", "fail", "fail", "pass", "original", "original", "original"),    # all fail: QLCoder's untouched query
    ("fail", "fail", "fail", "fail", "original", "original", "original"),    # the floor, whatever its own test (D-086)
    (None, "pass", "pass", "pass", "scoped_union_top1", "scoped_union_top1", "builtin"),   # the rung skipped
    (None, None, "pass", "pass", "builtin", "builtin", "builtin"),           # no entry offered: no extension to test
    ("error", "pass", "pass", "pass", "scoped_union_top1", "scoped_union_top1", "builtin"),  # an error is no pass
    ("unscorable", "unscorable", "unscorable", "unscorable", "original", "original", "original"),
])
def test_each_ladder_takes_the_first_candidate_that_passes_qlcoders_pair_test(scoped, top1, builtin, original, v2,
                                                                              v2_top1, gated):
    """D-085's ladders (`selections`), decided on the target side from QLCoder's own pair tests: in order, the first
    candidate that passes, else the floor; every candidate tried keeps its verdict and its reference identities."""
    table = {a: {"query": f"/q/{a}.ql", "compiles": True} for a in st.LADDER_ARMS}
    tests = {a: {"query": f"/q/{a}.ql", "vulnerable": {"db": "db-v", "result_key": f"{a}-v"},
                 "fixed": {"db": "db-f", "result_key": f"{a}-f"}, "pair": verdict}
             for a, verdict in (("scoped_union", scoped), ("scoped_union_top1", top1), ("builtin", builtin),
                                ("original", original)) if verdict}
    sel = st.selections(table, tests, factored=True)
    assert {k: x["selected"] for k, x in sel.items()} == {"v2": v2, "v2_top1": v2_top1, "gated_builtin": gated}
    for name, chosen in (("v2", v2), ("v2_top1", v2_top1)):
        tried = [x["arm"] for x in sel[name]["tests"]]
        assert tried == list(LADDERS[name])[:tried.index(chosen) + 1]             # in order, up to the selection
        for x in sel[name]["tests"]:
            assert x["pair"] == (tests[x["arm"]]["pair"] if x["arm"] in tests else "not tested")
            assert x["arm"] not in tests or (x["vulnerable"]["db"], x["fixed"]["result_key"]) == ("db-v",
                                                                                                 f"{x['arm']}-f")
    assert {k: x["candidates"] for k, x in sel.items()} == {k: list(v) for k, v in LADDERS.items()}
    assert LADDERS["v2"] == ("scoped_union", *LADDERS["v2_top1"])     # where the combined slot fails, d860365's ladder


def test_without_an_accepted_factoring_or_a_query_the_ladders_take_the_floor_or_nothing():
    table = {a: {"query": f"/q/{a}.ql"} for a in st.LADDER_ARMS}
    rejected = st.selections(table, {"scoped_union": {"pair": "pass"}}, factored=False)
    assert {k: (x["selected"], x["tests"]) for k, x in rejected.items()} == {
        "v2": ("original", []), "v2_top1": ("original", []), "gated_builtin": ("original", [])}
    nothing = st.selections({**table, "original": {"status": "missing"}}, {"builtin": {"pair": "fail", "query": "q",
                                                                                     "vulnerable": {}, "fixed": {}}},
                            factored=True)
    assert nothing["gated_builtin"]["selected"] is None and nothing["gated_builtin"]["why"].endswith(
        "nothing, the floor")


def test_a_candidates_compile_retry_comes_before_its_ladder_and_the_freeze_keeps_both(world):
    """Review V2-012, its synthetic draw: the extension's first compile times out. It is retried before the ladders
    are selected, so the method takes the extension that then compiles and passes; the freeze exports that pack with
    that selection, compiling nothing again."""
    from lwt.codeql_runner import CodeQLError
    from lwt.schemas import ErrorKind
    attempts = []

    def first_compile_times_out(query):
        if Path(query).parent.name == "scoped_union":
            attempts.append(query)
            if len(attempts) == 1:
                raise CodeQLError("query compile timed out", ErrorKind.QUERY_TIMEOUT)
    world.fake.hook = first_compile_times_out
    d = _draw(world)
    m = st.run_draw(d, world.paths)
    assert m["arms"]["scoped_union"]["compiles"] is None and len(attempts) == 2       # its build, then its retry
    assert m["record"]["ladders"]["v2"]["selected"] == "scoped_union"
    st.read_diff(world.paths, "dev", CVE, 1, "accepted")
    assert st.freeze_check(world.paths, "dev")["ok"] and len(attempts) == 2
    (record,) = st.records(world.paths, "dev", world.tmp / "bundle")
    assert record["arms"]["scoped_union"] and record["ladders"]["v2"]["selected"] == "scoped_union"


def test_a_recorded_draw_is_selected_on_its_validated_arm_table(world):
    """Review V2-012, its replication probe: a recorded draw whose built-in arm's build compile did not finish, and
    which its freeze validated after a retry, is selected on the validated table: the built-in arm is tested and
    taken once the extension fails, never passed over for QLCoder's query."""
    from lwt.codeql_runner import CodeQLError
    from lwt.schemas import ErrorKind
    builds = []

    def builtin_times_out_once(query):
        if Path(query).parent.name == "builtin":
            builds.append(query)
            if len(builds) == 1:
                raise CodeQLError("query compile timed out", ErrorKind.QUERY_TIMEOUT)
    world.fake.hook = builtin_times_out_once
    d = _draw(world)
    st.run_draw(d, world.paths)
    st.read_diff(world.paths, "dev", CVE, 1, "accepted")
    assert st.freeze_check(world.paths, "dev")["ok"]
    assert json.loads((d.dir / "arms.json").read_text())["arms"]["builtin"]["compiles"] is None   # the build's
    world.fake.pairs, world.fake.pair_tested = {"scoped_union": "fail", "scoped_union_top1": "fail"}, []
    ext = {"scoped_union": {"status": "built", "query": "/x/scoped_union/query.ql", "compiles": True}}
    got = st.select_recorded(d.dir, ext, world.paths, world.tmp / "replay" / "pair")
    assert set(world.fake.pair_tested[0][2]) == {"scoped_union", "scoped_union_top1", "builtin", "original"}
    assert {k: x["selected"] for k, x in got["ladders"].items()} == {"v2": "builtin", "v2_top1": "builtin",
                                                                     "gated_builtin": "builtin"}


def test_a_replayed_swap_recovered_by_its_retry_is_exported_with_the_selection_that_took_it(world, monkeypatch):
    """Review V2-012, round 3: a recorded draw (frozen before D-085) replayed through `extend` and `select`. The scoped
    swap's first compile times out at `extend`; `select` compiles it once more, it compiles, and v2 takes it. The
    exported record names that swap's query, built, because `extended` reads the swaps as `select` validated them."""
    from lwt.codeql_runner import CodeQLError
    from lwt.schemas import ErrorKind
    monkeypatch.setattr(st, "EXTENSIONS", ())
    d = _draw(world)
    st.run_draw(d, world.paths)
    st.read_diff(world.paths, "dev", CVE, 1, "accepted")
    assert st.freeze_check(world.paths, "dev")["ok"]
    (record,) = st.records(world.paths, "dev", world.tmp / "bundle")
    monkeypatch.setattr(st, "EXTENSIONS", EXTENSIONS)
    monkeypatch.setenv("LWT_DATA_ROOT", str(world.paths.data))
    attempts = []

    def first_compile_times_out(query):
        if Path(query).parent.name == "scoped_union":
            attempts.append(query)
            if len(attempts) == 1:
                raise CodeQLError("query compile timed out", ErrorKind.QUERY_TIMEOUT)
    world.fake.hook = first_compile_times_out
    out = world.tmp / "replay"
    assert st.main(["extend", "--draw", str(d.dir), "--out", str(out)]) == 0
    assert st.main(["select", "--draw", str(d.dir), "--extensions", str(out)]) == 0
    built = json.loads((out / "extensions.json").read_text())["arms"]
    selection = json.loads((out / "ladders.json").read_text())
    assert built["scoped_union"]["compiles"] is None and len(attempts) == 2          # its build, then its retry
    assert selection["extensions"]["scoped_union"]["compiles"] is True
    assert "compile_error" not in selection["extensions"]["scoped_union"]
    assert selection["ladders"]["v2"]["selected"] == "scoped_union"
    exported = st.extended(record, selection)
    assert exported["arms"]["scoped_union"] == built["scoped_union"]["query"]
    assert exported["arm_status"]["scoped_union"] == "built" and exported["ladders"] == selection["ladders"]


def test_scratch_without_its_builder_stays_pending_until_a_later_run(world, monkeypatch):
    monkeypatch.setattr(st, "scratch_builder", lambda: None)
    d = _draw(world)
    m = st.run_draw(d, world.paths)
    assert (m["status"], m["run_status"], m["arms"]["scratch"]["status"]) == ("scored", "incomplete", "pending")
    assert not (d.dir / "controls" / "scratch.json").exists()
    assert not st.freeze_check(world.paths, "dev")["ok"]
    monkeypatch.undo()
    def no_rule(seed_run, factored, run_id, *, paths):
        st._write(paths.runs / run_id / "scratch_summary.json", {"lift_run": f"{run_id}-lift", "rule": None,
                                                                 "stopped": None, "why": ["no version compiled"]})
    monkeypatch.setattr(st, "scratch_builder", lambda: no_rule)
    m = st.run_draw(d, world.paths)
    assert m["run_status"] == "complete" and m["arms"]["scratch"]["status"] == "no_rule"


# -- the freeze check and the scorer's inputs --------------------------------------------------------------------------

def test_the_freeze_check_needs_every_hash_and_the_operators_reading_of_the_diff(world):
    d = _draw(world)
    assert st.freeze_check(world.paths, "dev")["problems"] == [f"{d.label}: no manifest (the draw never finished)"]
    with pytest.raises(SystemExit):
        st.records(world.paths, "dev", world.tmp / "bundle")
    m = st.run_draw(d, world.paths)
    assert [p for p in st.freeze_check(world.paths, "dev")["problems"] if "read-diff" in p]
    st.read_diff(world.paths, "dev", CVE, 1, "accepted")
    check = st.freeze_check(world.paths, "dev")
    assert check["ok"] and (st.root(world.paths, "dev") / "freeze.json").exists()
    (record,) = st.records(world.paths, "dev", world.tmp / "bundle")
    assert (record["target"], record["draw"], record["status"]) == (CVE, 1, "scored")
    assert record["arms"]["learned"] == m["arms"]["learned"]["query"] and set(record["arms"]) == {*st.ARMS,
                                                                                                    *EXTENSIONS}
    assert {k: x["selected"] for k, x in record["ladders"].items()} == {
        "v2": "scoped_union", "v2_top1": "scoped_union_top1", "gated_builtin": "builtin"}
    assert record["ladders"] == m["record"]["ladders"]                               # frozen as the draw recorded them
    lines = (world.tmp / "bundle" / "draws.jsonl").read_text().splitlines()       # the bundle (S6-PL-002)
    assert [json.loads(x) for x in lines] == [record]                                # one record per scheduled draw
    assert json.loads((world.tmp / "bundle" / "targets.json").read_text()) == [{"target": CVE, "cve": CVE}]
    Path(m["arms"]["learned"]["query"]).write_text("changed")            # an artifact changed after hashing
    problems = st.freeze_check(world.paths, "dev")["problems"]
    assert any("arm learned" in p and "changed" in p for p in problems)


# -- public inputs only (design review S6-003; target preparation review TP-001) ---------------------------------------

def test_target_side_inputs_ignore_a_registered_specification(world, monkeypatch, tmp_path):
    """A label builder's spec registered for the target changes reference_cases(), but neither the offer's inputs nor
    the Stage 5 control's recognizer inputs."""
    spec = challenges.SubjectSpec(cve=CVE, file="src/main/java/org/zeroturnaround/zip/ZipUtil.java",
                                  method="getRootName", vuln_anchor="x", ref_check="x", late_anchor="x", checks={},
                                  reference_escapes=frozenset(), renames={}, sink_methods=("Other.java::write",))
    d = _draw(world)
    f = {"status": "accepted", "host": {"query": str(_pack(tmp_path / "host", slot=SLOT))}}
    lib = memory._read(st.SIMPLE_MEMORY_DIR / "C-b7354331@v1")

    def inputs():
        world.fake.seen.clear()
        o = st.offer(d, f, world.paths)
        seen = []
        monkeypatch.setattr(memory_run, "case_row", lambda runner, q, c: seen.append(
            (c.case_id, c.target_methods, c.sink_methods, str(c.source))) or {"positive": False})
        memory_run.recognizer(world.paths, CVE, tmp_path / f"r{len(list(tmp_path.glob('r*')))}", runner=object(),
                              public_only=True)(lib)
        return o["reference"], list(world.fake.seen), seen

    without = inputs()
    with monkeypatch.context() as m:
        m.setitem(challenges.SUBJECTS, CVE, spec)
        assert refine_run.reference_cases(world.paths, CVE)[0].target_methods == (f"{spec.file}::getRootName",)
        assert inputs() == without                                     # the spec reaches no target-side step
    assert without[0]["reference-vulnerable"]["target_methods"] == [
        "src/main/java/org/zeroturnaround/zip/ZipUtil.java::Unpacker.process",
        "src/main/java/org/zeroturnaround/zip/ZipUtil.java::Unwraper.getRootName",
        "src/main/java/org/zeroturnaround/zip/ZipUtil.java::Unwraper.process"]


def test_the_stage5_control_passes_public_only_to_its_recognizer(monkeypatch, tmp_path):
    from lwt import qlcoder_adapter
    got = {}
    monkeypatch.setattr(memory_run, "recognizer", lambda paths, cve, out, **kw: got.update(kw) or (lambda r: {}))
    monkeypatch.setattr(memory, "plan", lambda lib, **kw: memory.Selection(retrieval={"retrieved": []}))
    ctx = SimpleNamespace(run_dir=tmp_path, run_id="t-1", cve=CVE, condition="M", paths=None,
                          limits={"max_retrieved_components": 2, "memory_token_budget": 3000})
    lib = SimpleNamespace(digest="D", path=Path("sonnet55-M-p1"))
    qlcoder_adapter.plan_memory(ctx, lib, "diff", block="sonnet55", replicate=1, public_only=True)
    assert got == {"public_only": True}


# -- matched compute (lwt.qlcoder_continue) ----------------------------------------------------------------------------

def test_matched_compute_starts_from_the_feedback_the_next_window_would_have_received(tmp_path):
    """The reviewer's case: iteration 2 wrote no query, and upstream saved its failure feedback: the continuation
    gets that feedback, not one generated again for iteration 1. An accepted last iteration has no saved feedback: it
    is generated again from that iteration's frozen pack."""
    results = tmp_path / "analysis" / "results"
    results.mkdir(parents=True)
    (results / "feedback_iter_2.txt").write_text("## Iteration 2 Results\nError: Query file not found\n")
    q1 = _pack(tmp_path / "q1")
    rejected = {"run_id": "t-1", "accepted": False, "analysis_dir": str(results.parent),
                "iterations": [{"iteration": 1, "query_path": str(q1)}, {"iteration": 2, "query_path": None}]}
    start = last_feedback(rejected)
    assert (start["iteration"], start["source"], start["text"]) == (2, "saved", "## Iteration 2 Results\n"
                                                                              "Error: Query file not found\n")
    frozen = _frozen(q1, tmp_path / "frozen")
    accepted = {**rejected, "accepted": True, "accepted_iteration": 1, "final_frozen": frozen,
                "iterations": [{"iteration": 1, "query_path": str(results / "CVE-x-query-iter-1.ql")}]}
    assert last_feedback(accepted) == {"iteration": 1, "source": "regenerated", "frozen": frozen,
                                       "query_name": "CVE-x-query-iter-1.ql"}
    (results / "feedback_iter_2.txt").unlink()
    with pytest.raises(SystemExit):                                       # never feedback for another iteration
        last_feedback(rejected)
    windows_ = [{"iteration": 3, "query_path": "W3", "success": True, "frozen": {"query": "F3"}},
                {"iteration": 4, "query_path": "W4", "success": False, "frozen": {"query": "F4"}}]
    assert kept(accepted, windows_) == ({"query": "F3"}, "iteration 3")               # the snapshot, not W3
    assert kept(accepted, [{**w, "success": False} for w in windows_]) == (frozen, "the continued run's accepted query")
    assert kept(rejected, [{**w, "success": False} for w in windows_]) == (None, None)


def test_matched_compute_runs_upstreams_steps_for_each_window_without_stopping_at_acceptance(tmp_path):
    calls = []

    class Agent:
        iteration_results = []

        async def _test_iteration_query(self, result, task, out, i):
            calls.append(("test", i, result["output"]))
            return SimpleNamespace(iteration_number=i)

        def _generate_feedback(self, it, task):
            return f"feedback {it.iteration_number}"

        def _create_refinement_prompt(self, task, feedback, i, name):
            calls.append(("prompt", i, feedback, name))
            return f"prompt {i}"

        async def _execute_single_context_window(self, config, prompt, out, task, phase, name):
            calls.append(("window", name, prompt))
            return {"success": True, "output": "QUERY_FILE_PATH: x"}

    saved = {"iteration": 2, "source": "saved", "text": "saved feedback 2"}
    assert asyncio.run(windows(Agent(), None, tmp_path, saved, 3, 2, "cve_analysis_x")) is None
    assert calls == [("prompt", 3, "saved feedback 2", "cve_analysis_x"), ("window", "phase3_iter_3", "prompt 3"),
                     ("test", 3, "QUERY_FILE_PATH: x"),
                     ("prompt", 4, "feedback 3", "cve_analysis_x"), ("window", "phase3_iter_4", "prompt 4"),
                     ("test", 4, "QUERY_FILE_PATH: x")]
    assert (tmp_path / "feedback_iter_4.txt").read_text() == "feedback 4"
    calls.clear()
    src = _pack(tmp_path / "src", query="import Rule\nselect 1\n")
    (src.parent / "Rule.qll").write_text("predicate rule() { any() }\n")
    out = tmp_path / "out"
    out.mkdir()
    regenerated = {"iteration": 2, "source": "regenerated", "frozen": _frozen(src, tmp_path / "frozen"),
                   "query_name": "CVE-x-query-iter-2.ql"}
    asyncio.run(windows(Agent(), None, out, regenerated, 3, 1, "c"))
    assert calls[0] == ("test", 2, f"QUERY_FILE_PATH: {out / 'CVE-x-query-iter-2.ql'}")    # its frozen bytes
    assert (out / "CVE-x-query-iter-2.ql").read_text() == "import Rule\nselect 1\n"
    assert (out / "Rule.qll").read_text() == "predicate rule() { any() }\n"
    assert calls[1] == ("prompt", 3, "feedback 2", "c")


def test_matched_compute_restores_every_file_the_agent_could_see(tmp_path):
    from lwt.qlcoder_continue import resume
    orig = tmp_path / "orig"
    (orig / "work" / "notes").mkdir(parents=True)
    (orig / "corpus").mkdir()
    (orig / "corpus" / "chroma.sqlite3").write_text("db")
    (orig / "work" / "CVE-x-query-iter-1.ql").write_text("select 1\n")
    (orig / "work" / "analysis.md").write_text("the agent's notes\n")                 # the reviewer's probe
    (orig / "work" / "notes" / "sinks.txt").write_text("FileOutputStream\n")
    (orig / "work" / ".codex").mkdir()                                                 # the CLI's, not the agent's
    ctx = SimpleNamespace(run_dir=tmp_path / "new", workspace=tmp_path / "new" / "work")
    (ctx.run_dir / "corpus").mkdir(parents=True)
    ctx.workspace.mkdir()
    (ctx.workspace / "qlpack.yml").write_text("name: q\n")
    resumed = resume(ctx, orig)
    assert resumed == {"workspace": ["CVE-x-query-iter-1.ql", "analysis.md", "notes/sinks.txt", "qlpack.yml"],
                       "skipped": [".codex"]}
    assert (ctx.run_dir / "corpus" / "chroma.sqlite3").read_text() == "db"


def test_matched_compute_records_its_allowance_and_each_windows_time_and_tokens(tmp_path):
    from lwt.budget import Caps, Ledger, Usage
    from lwt.qlcoder_continue import allowance, window_usage
    from lwt.schemas import BillingChannel
    ledger = Ledger(tmp_path / "ledger.sqlite3")
    inv = ledger.begin(run_id="t-2", stage="s", provider="anthropic", harness="claude-code", harness_version="x",
                       channel=BillingChannel.SUBSCRIPTION, role="phase3_iter_2", requested_model="m", caps=Caps())
    ledger.settle(inv, Usage(10, 20, 30, 40), returned_model="m")
    ctx = SimpleNamespace(invocations=[{"phase": "phase3_iter_2", "invocation_id": inv, "duration_s": 12.5,
                                        "error_kind": None}])
    (w,) = window_usage(ctx, ledger)
    assert (w["wall_s"], w["status"], w["tokens"]["total"]) == (12.5, "settled", 100)
    a = allowance({"max_turns_per_context_window": 50, "context_window_timeout_s": 3600}, 2)
    assert (a["windows"], a["per_window"]) == (2, {"max_turns": 50, "timeout_s": 3600})


def test_the_development_fit_packages_the_hand_written_rule_as_an_entry(tmp_path):
    st.dev_fit(tmp_path / "fit", SOURCE, OPERATION)
    (e,) = st.load_fit(tmp_path / "fit")
    code = e.code.read_text()
    assert e.source_cve == SOURCE and e.operation == OPERATION and e.summary["provenance"]["kind"].startswith(
        "development fake")
    assert "predicate recognizes(" in code and "predicate prerequisites(" in code and "bindingset[c, v, node]" in code
    assert "predicate isContainmentGuarded" not in code and "predicate guards(" in code
    from lwt.protection import slot_library
    assert slot_library(code).count("predicate isContainmentGuarded") == 1


# -- the driver ----------------------------------------------------------------------------------------------------------

def test_the_driver_starts_one_lane_per_target_and_waits_for_all(world, monkeypatch, tmp_path):
    started = []

    class Popen:
        def __init__(self, cmd, **kw):
            started.append(cmd)

        def wait(self):
            return 0

    fit2 = tmp_path / "fit2"
    _entry(fit2, "e", SOURCE)
    st.schedule(world.paths, "s6", [CVE, "CVE-2020-35460"], [world.fit, fit2], development=True)   # before Popen is faked (git)
    monkeypatch.setattr(st.subprocess, "Popen", Popen)
    out = st.run(world.paths, "s6", [CVE, "CVE-2020-35460"], [world.fit, fit2], development=True)
    assert [c[c.index("--target") + 1] for c in started] == [CVE, "CVE-2020-35460"]
    assert all(c[1:4] == ["-m", "lwt.stage6_target", "lane"] for c in started)
    assert out["lanes"] == {CVE: 0, "CVE-2020-35460": 0} and set(out["draws"].values()) == {"no manifest"}


def test_a_lane_runs_its_draws_in_order_each_under_the_cve_lock(world, monkeypatch, tmp_path):
    import fcntl
    from lwt.process import CVE_LOCK_ENV
    fit2 = tmp_path / "fit2"
    _entry(fit2, "e", SOURCE)
    st.schedule(world.paths, "s6", [CVE], [world.fit, fit2], development=True)
    seen = []

    def run_draw(d, paths, code=None):
        with (paths.data / "cache" / "locks" / f"{CVE}.lock").open("a") as f:      # another process: refused
            with pytest.raises(BlockingIOError):
                fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        seen.append((d.k, __import__("os").environ.get(CVE_LOCK_ENV)))
        m = {"draw": d.k, "status": "scored", "reason": None, "run_status": "complete"}
        st._write(d.dir / "manifest.json", m)
        return m

    monkeypatch.setattr(st, "run_draw", run_draw)
    assert [m["draw"] for m in st.lane(world.paths, "s6", CVE)] == [1, 2]
    assert seen == [(1, CVE), (2, CVE)] and __import__("os").environ.get(CVE_LOCK_ENV) is None
    assert [m["draw"] for m in st.lane(world.paths, "s6", CVE)] == [1, 2] and len(seen) == 2   # done: not again


@pytest.mark.codeql
def test_the_packaged_hand_written_entry_matches_the_rule_on_the_two_write_fixture(repo_root, data_root, codeql_home,
                                                                                   tmp_path):
    """The entry format compiles in both slot modes (`prerequisites` needs its bindingset), and the hand-written rule
    packaged as an entry protects exactly the writes the rule itself protects."""
    from lwt import reference_rule as rr
    from lwt.codeql_runner import CodeQLRunner, DbSpec
    from lwt.protection import slot_library
    from lwt.refine_run import assemble
    runner = CodeQLRunner(LwtPaths(repo=repo_root, data=data_root), codeql_home, threads=4, ram_mb=8192,
                          cache_root=tmp_path / "cache", scratch_root=tmp_path / "scratch")
    fixture = rr.FIXTURES / "REF-TWO-WRITES"                                  # s6-reference c5abc2a: FIXTURE_NAMES
    src = fixture / "src"
    db = runner.create_db(src, DbSpec(source_digest=tree_digest(src, symlinks="record"),
                                      build_recipe={"dependency_network": "none", "runner": "host"}))
    ends = {}
    for name, text in (("rule", rr.library(strict=False)), ("entry", slot_library(st.reference_entry())),
                       ("entry_no_conditions", slot_library(st.reference_entry(), conditions=False))):
        (tmp_path / f"{name}.qll").write_text(text)
        res = runner.analyze(db, assemble(fixture / "query" / "probe.ql", tmp_path / f"{name}.qll", tmp_path / name))
        ends[name] = sorted({e for a in rr.sarif_results(res.sarif_path) for e in rr.endpoints(a)})
    assert ends["rule"] and ends["entry"] == ends["rule"] == ends["entry_no_conditions"]


def test_compile_status_and_call_overlap_read_the_runner_and_never_take_an_error_for_evidence(tmp_path):
    from lwt.codeql_runner import CodeQLError
    from lwt.schemas import ErrorKind
    sarif = tmp_path / "r.sarif"
    sarif.write_text(json.dumps({"runs": [{"results": [{"message": {"text": "File.getCanonicalPath"}},
                                                       {"message": {"text": "File.getCanonicalPath"}}]}]}))

    class Runner:
        def __init__(self, kind=None):
            self.kind = kind

        def analyze(self, db, query):
            if self.kind:
                raise CodeQLError("failed", self.kind)
            return SimpleNamespace(sarif_path=sarif)

        def compile(self, query):
            if self.kind:
                raise CodeQLError("failed", self.kind)

    q = _pack(tmp_path / "q")
    assert st.compile_status(Runner(), q) == {"compiles": True}
    assert st.compile_status(Runner(ErrorKind.COMPILE), q)["compiles"] is False
    assert st.compile_status(Runner(ErrorKind.QUERY_TIMEOUT), q)["compiles"] is None
    calls = [{"type": "File", "member": "getCanonicalPath"}, {"type": "String", "member": "startsWith"}]
    assert st.call_overlap(Runner(), None, calls, tmp_path / "c1") == 0.5
    assert st.call_overlap(Runner(ErrorKind.HARNESS), None, calls, tmp_path / "c2") is None
    assert st.call_overlap(Runner(), None, [], tmp_path / "c3") == 0.0


def test_a_matched_compute_summary_reads_as_any_runs(tmp_path):
    original, window = _pack(tmp_path / "o"), _pack(tmp_path / "w", query=QUERY + "// window\n")
    fo, fw = _frozen(original, tmp_path / "fo"), _frozen(window, tmp_path / "fw")
    base_ = {"max_iteration": 2, "invocations": [{"phase": "phase3_iter_2", "error_kind": None},
                                                 {"phase": "phase3_iter_3", "error_kind": None}],
             "iterations": [{"iteration": 2, "query_path": str(window), "compiled": True, "success": False,
                             "frozen": fw},
                            {"iteration": 3, "query_path": None, "compiled": False, "success": False, "frozen": None}]}
    kept_original = tmp_path / "a.json"
    kept_original.write_text(json.dumps({**base_, "accepted": True, "final_query": fo["query"], "final_frozen": fo,
                                         "error_kind": None, "kept_from": "the continued run's accepted query"}))
    rec = st.query_record(kept_original, tmp_path / "f1")
    assert rec["status"] == "accepted" and rec["hash"] == fo["hash"]
    none_passed = tmp_path / "b.json"
    none_passed.write_text(json.dumps({**base_, "accepted": False, "final_query": None, "error_kind": None}))
    rec = st.query_record(none_passed, tmp_path / "f2")
    assert (rec["status"], rec["error_kind"], rec["frozen"]) == ("rejected", "synthesis", fw)


# -- every arm compiles before the freeze --------------------------------------------------------------------------------

def test_an_arm_that_does_not_compile_is_retried_before_the_freeze_then_exported_as_unavailable(world, tmp_path):
    """The reviewer's two-draw probe: only draw 1's hand-written arm fails to compile (a timeout), draw 1's built-in
    arm is refused by CodeQL. Each is compiled once more against the same bytes: the built-in arm, a ladder candidate,
    before the draw's ladders are selected (review V2-012), the hand-written arm at the freeze check; what still fails
    is exported as unavailable with its reason, and both draws get their record."""
    from lwt.schemas import ErrorKind
    fit2 = tmp_path / "fit2"
    _entry(fit2, "e-plexus-utils", SOURCE)
    st.schedule(world.paths, "two", [CVE], [world.fit, fit2], development=True)
    d1, d2 = st.draws(world.paths, "two")
    world.fake.broken_paths = {"-d1/arms/hand_written/": ErrorKind.QUERY_TIMEOUT, "-d1/arms/builtin/": ErrorKind.COMPILE}
    for d in (d1, d2):
        m = st.run_draw(d, world.paths)
        st.read_diff(world.paths, "two", CVE, d.k, "accepted")
    assert (m["arms"]["builtin"]["compiles"], m["arms"]["hand_written"]["compiles"]) == (True, True)    # draw 2
    m1 = json.loads((d1.dir / "manifest.json").read_text())
    assert (m1["arms"]["builtin"]["compiles"], m1["arms"]["hand_written"]["compiles"]) == (False, None)
    world.fake.broken_paths = {"-d1/arms/builtin/": ErrorKind.COMPILE}      # the timeout was transient
    n = len(world.fake.compiled)
    check = st.freeze_check(world.paths, "two")
    assert check["ok"] and check["unavailable"] == {f"{CVE} draw 1": {"builtin": "does not compile: query compile "
                                                                                 "failed (path)"}}
    assert len(world.fake.compiled) == n + 1                                  # the hand-written arm, once more
    attempts = [json.loads(x) for x in (d1.dir / "compiles.jsonl").read_text().splitlines()]
    assert [(x["arm"], x["compiles"]) for x in attempts] == [("builtin", False), ("hand_written", True)]
    r1, r2 = st.records(world.paths, "two", world.tmp / "bundle")
    assert r1["arms"]["builtin"] is None and r1["arm_status"]["builtin"].startswith("unavailable (does not compile")
    assert r1["arms"]["hand_written"] == m1["arms"]["hand_written"]["query"]  # compiled on its retry: exported
    assert all(r2["arms"][a] for a in st.ARMS) and len(world.fake.compiled) == n + 1   # frozen: nothing recompiled


def test_the_runner_compiles_under_a_slot_with_its_threads_and_ram(tmp_path):
    from contextlib import contextmanager

    from lwt.codeql_runner import CodeQLError, CodeQLRunner
    from lwt.schemas import ErrorKind
    home = tmp_path / "codeql-home"
    home.mkdir()
    (home / "codeql").write_text(
        '#!/bin/sh\necho "$@" >> "%s"\ncase "$1" in\n'
        '  version) echo \'{"version": "0.0.0-fake", "sha": "fake"}\'; exit 0;;\n'
        '  query) if grep -q BROKEN "$6"; then exit 1; fi; exit 0;;\nesac\nexit 1\n' % (tmp_path / "args.log"))
    (home / "codeql").chmod(0o755)
    paths = LwtPaths(repo=tmp_path / "repo", data=tmp_path / "data")
    paths.cache.mkdir(parents=True)
    runner = CodeQLRunner(paths, home, threads=3, ram_mb=5000, cache_root=tmp_path / "cache",
                          scratch_root=tmp_path / "scratch")
    held, lock = [], runner._lock

    @contextmanager
    def slot():
        with lock():
            held.append(True)
            yield
    runner._lock = slot
    runner.compile(_pack(tmp_path / "ok"))
    with pytest.raises(CodeQLError) as e:
        runner.compile(_pack(tmp_path / "bad", query=QUERY + "// BROKEN\n"))
    assert e.value.kind is ErrorKind.COMPILE and held == [True, True]
    compiles = [line.split() for line in (tmp_path / "args.log").read_text().splitlines() if line.startswith("query")]
    assert [c[:5] for c in compiles] == [["query", "compile", "--threads=3", "--ram=5000",
                                          f"--common-caches={runner.common_caches}"]] * 2
    assert [Path(c[5]).parent.name for c in compiles] == ["ok", "bad"]
    kept = [p for p in (tmp_path / "scratch").iterdir() if p.name.startswith("compile-")]
    assert [p.name for p in kept[0].iterdir() if p.name == "compile.log"] and len(kept) == 1   # the failure's log only
    runner._codeql = lambda args, **kw: -1                                     # a compile that timed out
    with pytest.raises(CodeQLError) as e:
        runner.compile(_pack(tmp_path / "slow"))
    assert e.value.kind is ErrorKind.QUERY_TIMEOUT


# -- the frozen pack is the one evaluated (review S6R-001) ---------------------------------------------------------------

def test_a_later_window_cannot_change_an_earlier_iterations_frozen_pack(tmp_path):
    """Iteration 1's query imports Rule.qll; window 2 overwrites Rule.qll and window 3 deletes it. Iteration 1's
    snapshot keeps the Rule.qll it was evaluated with, and the record exports that snapshot, never the run's files."""
    from lwt.qlcoder_adapter import snapshot
    results = tmp_path / "run" / "results"
    q1 = _pack(results, query="import Rule\nselect 1\n", slot=None)
    (results / "Rule.qll").write_text("predicate rule() { any() }  // as evaluated in iteration 1\n")
    ctx = SimpleNamespace(run_dir=tmp_path / "run")

    def it(n, query, compiled=True):
        return SimpleNamespace(iteration_number=n, query_path=str(query), compilation_successful=compiled)
    f1 = snapshot(ctx, it(1, q1))
    (results / "Rule.qll").write_text("predicate rule() { none() }  // window 2\n")
    q2 = results / "q2.ql"
    q2.write_text("import Rule\nselect 2\n")
    f2 = snapshot(ctx, it(2, q2))
    (results / "Rule.qll").unlink()                                      # window 3 deletes the dependency
    assert snapshot(ctx, it(3, results / "q3.ql", compiled=False)) is None
    assert "as evaluated in iteration 1" in (Path(f1["query"]).parent / "Rule.qll").read_text()
    assert "window 2" in (Path(f2["query"]).parent / "Rule.qll").read_text()
    summary = tmp_path / "run_summary.json"
    summary.write_text(json.dumps({"accepted": False, "error_kind": None, "max_iteration": 3, "upstream_error": "max",
                                   "invocations": [{"phase": f"phase3_iter_{i}", "error_kind": None} for i in (1, 2, 3)],
                                   "iterations": [{"iteration": 1, "compiled": True, "frozen": f1},
                                                  {"iteration": 2, "compiled": True, "frozen": None},
                                                  {"iteration": 3, "compiled": False, "frozen": None}]}))
    rec = st.query_record(summary, tmp_path / "out")                    # the last compiling snapshot: iteration 1's
    assert rec["status"] == "rejected" and "as evaluated in iteration 1" in (tmp_path / "out" / "Rule.qll").read_text()
    (Path(f1["query"]).parent / "Rule.qll").write_text("tampered\n")    # a snapshot that changed is refused
    with pytest.raises(SystemExit):
        st.query_record(summary, tmp_path / "out2")


# -- the freeze validates what the scorer receives (review S6R-005) -------------------------------------------------------

def _frozen_draw(world):
    d = _draw(world)
    st.run_draw(d, world.paths)
    st.read_diff(world.paths, "dev", CVE, 1, "accepted")
    return d


def test_the_freeze_needs_a_complete_pack_digest_for_every_exported_query(world):
    d = _frozen_draw(world)
    m = json.loads((d.dir / "manifest.json").read_text())
    del m["arms"]["learned"]["pack_digest"]                     # the probe: no pack digest, and only the slot changed
    (d.dir / "manifest.json").write_text(json.dumps(m))
    (Path(m["arms"]["learned"]["query"]).parent / "ContainmentGuard.qll").write_text("predicate x() { any() }\n")
    problems = st.freeze_check(world.paths, "dev")["problems"]
    assert any("arm learned" in p and "no pack_digest recorded" in p for p in problems)
    assert not (st.root(world.paths, "dev") / "freeze.json").exists()


def test_the_scorer_gets_the_arm_table_the_freeze_validated(world, tmp_path):
    d = _frozen_draw(world)
    m = json.loads((d.dir / "manifest.json").read_text())
    other = _pack(tmp_path / "other", slot="BROKEN")
    m["record"]["arms"]["learned"] = str(other)                 # the probe: the record names an unchecked query
    (d.dir / "manifest.json").write_text(json.dumps(m))
    assert any("names other queries than the checked arm table" in p
               for p in st.freeze_check(world.paths, "dev")["problems"])
    m["record"]["arms"]["learned"] = m["arms"]["learned"]["query"]
    (d.dir / "manifest.json").write_text(json.dumps(m))
    assert st.freeze_check(world.paths, "dev")["ok"]
    frozen = json.loads((st.root(world.paths, "dev") / "freeze.json").read_text())
    table = frozen["draws"][d.label]["arms"]
    assert table["learned"] == {k: m["arms"]["learned"][k] for k in ("query", "hash", "pack_digest")}
    (record,) = st.records(world.paths, "dev", world.tmp / "bundle")
    assert record["arms"] == {a: x and x["query"] for a, x in table.items()}
    m["record"]["arms"]["learned"] = str(other)                 # after the freeze: a changed draw is refused
    (d.dir / "manifest.json").write_text(json.dumps(m))
    with pytest.raises(SystemExit):
        st.records(world.paths, "dev", world.tmp / "bundle")


# -- the offer's ranking (review S6R-002) ---------------------------------------------------------------------------------

def _two_entry_offer(world, *, pairs=(3, 2)):
    _entry(world.fit, "e-plexus-archiver", "CVE-2023-37460", pairs=pairs[1])
    (world.fit / "LIBRARY.json").write_text(json.dumps({"entries": [
        {**e, "pairs_completed": pairs[0] if e["source_cve"] == SOURCE else pairs[1]}
        for e in json.loads((world.fit / "LIBRARY.json").read_text())["entries"]]}))
    d = _draw(world)
    return d, {"status": "accepted", "host": {"query": str(_pack(world.tmp / "host", slot=SLOT))}}


def test_a_failed_evaluation_of_the_winner_gives_no_offer_and_never_promotes_the_next_entry(world):
    """The reviewer's probe: both entries compile and have the operation; the one with more admission pairs wins the
    ranking, and its historical evaluation fails: no offer, and the runner-up is not offered."""
    d, f = _two_entry_offer(world)
    world.fake.consistency = "unknown"
    o = st.offer(d, f, world.paths)
    assert (o["status"], o["selected"], o["offered"]) == ("fallback", "entries/e-plexus-utils", None)
    assert [s for s in world.fake.seen if s[0] == "consistency"] == [("consistency", "reference-vulnerable", (
        "src/main/java/org/zeroturnaround/zip/ZipUtil.java::Unpacker.process",
        "src/main/java/org/zeroturnaround/zip/ZipUtil.java::Unwraper.getRootName",
        "src/main/java/org/zeroturnaround/zip/ZipUtil.java::Unwraper.process"))]        # once, on the winner


def test_an_unknown_measurement_that_could_change_the_winner_is_retried_then_leaves_the_offer_undecided(world):
    d, f = _two_entry_offer(world, pairs=(2, 2))                # tied on pairs: the overlap decides
    world.fake.overlaps = {"e-plexus-archiver": None}
    o = st.offer(d, f, world.paths)
    assert o["status"] == "undecided" and o["offered"] is None and world.fake.measured.count("e-plexus-archiver") == 2
    assert not [s for s in world.fake.seen if s[0] == "consistency"]                # no winner, no evaluation
    world.fake.overlaps = {"e-plexus-archiver": None, "e-plexus-utils": 1.0}   # at best it ties at 1.0 and loses
    o = st.offer(d, f, world.paths)                                            # on its larger CVE id: decided
    assert (o["status"], o["selected"]) == ("offered", "entries/e-plexus-utils")


def test_unknown_eligibility_only_matters_when_the_entry_could_win(world):
    d, f = _two_entry_offer(world, pairs=(3, 2))
    world.fake.compiles = {"e-plexus-archiver": None}           # the runner-up's compilation never finishes
    o = st.offer(d, f, world.paths)
    assert (o["status"], o["selected"]) == ("offered", "entries/e-plexus-utils")
    world.fake.compiles = {"e-plexus-utils": None}               # the leader's: it might be eligible and win
    o = st.offer(d, f, world.paths)
    assert o["status"] == "undecided" and "e-plexus-utils could outrank" in o["why"]


def test_rank_agrees_with_protection_select_when_everything_is_known():
    from lwt.protection import select
    rows = [{"entry": f"e{i}", "source_cve": f"CVE-{i % 3}", "pairs_completed": p, "call_overlap": o,
             "eligible": True, "why": None} for i, (p, o) in enumerate([(3, 0.5), (3, 0.7), (2, 1.0), (3, 0.7)])]
    winner, undecided = st.rank(rows)
    assert undecided == [] and winner is select(rows)


# -- terminal outcomes of the controls (review S6R-004) -------------------------------------------------------------------

def test_a_stop_after_a_passing_window_keeps_the_passing_pack(tmp_path):
    """The reviewer's case: the base passed, a later window compiled without passing, then a rate limit. Matched
    compute keeps the passing pack (recorded with the stop); an isolation violation keeps nothing."""
    base_q, window_q = _pack(tmp_path / "b"), _pack(tmp_path / "w", query=QUERY + "// window\n")
    fb, fw = _frozen(base_q, tmp_path / "fb"), _frozen(window_q, tmp_path / "fw")
    summary = {"accepted": True, "final_query": fb["query"], "final_frozen": fb, "max_iteration": 2,
               "error_kind": "rate_limited", "stopped": {"error_kind": "rate_limited", "reason": "rate limited"},
               "kept_from": "the continued run's accepted query",
               "iterations": [{"iteration": 2, "compiled": True, "success": False, "frozen": fw}],
               "invocations": [{"phase": "phase3_iter_2", "error_kind": None}]}
    (tmp_path / "s.json").write_text(json.dumps(summary))
    rec = st.query_record(tmp_path / "s.json", tmp_path / "o1")
    assert (rec["status"], rec["hash"], rec["stop"], rec["terminal"]["status"]) == (
        "accepted", fb["hash"], "rate limited", "accepted")
    (tmp_path / "i.json").write_text(json.dumps({**summary, "error_kind": "isolation_violation"}))
    rec = st.query_record(tmp_path / "i.json", tmp_path / "o2")
    assert (rec["status"], rec["query"]) == ("error", None)


def test_the_stage5_control_exports_stage5s_terminal_outcome_and_a_marked_diagnostic(world):
    """An exhausted M run: Stage 5's `outcome` gives no final query and a synthesis failure; its last compiling query
    is exported beside that outcome as a rejected diagnostic, and the draw record says so."""
    world.fake.accepted = False
    m = st.run_draw(_draw(world), world.paths)
    control = m["records"]["controls"]["simple_memory_stage5"]
    assert control["terminal"] == {"status": "failed", "error_kind": "synthesis"}
    assert control["status"] == "rejected" and control["query"]
    assert m["record"]["arm_status"]["simple_memory_stage5"] == "rejected_diagnostic"
    assert m["record"]["arms"]["simple_memory_stage5"] == control["query"]


# -- a scored schedule takes only the library's frozen fits (review S6R-007) ----------------------------------------------

def _library_fit(paths, k: int, batch: str = "main", *, admitted: bool = True) -> Path:
    """Fit K of BATCH as the library stream freezes it: entries/<CVE>/{entry.qll, summary.json}, LIBRARY.json, and the
    store's records (fits.jsonl, attempts.jsonl)."""
    store = paths.data / "data" / "stage6" / "library" / batch
    fit, attempt = store / f"fit{k}", f"{SOURCE}-fit{k}-1"
    d = fit / "entries" / SOURCE
    d.mkdir(parents=True)
    (d / "entry.qll").write_text(RULE)
    (d / "summary.json").write_text(json.dumps({"source_cve": SOURCE, "attempt": attempt, "fit": k, "batch": batch,
                                                "admitted": admitted, "operation": OPERATION}))
    st._write(fit / "LIBRARY.json", {"name": f"{batch}-fit{k}", "batch": batch, "fit": k, "model": "claude-sonnet-5-5",
                                     "attempts": [attempt], "entries": [
        {"source_cve": SOURCE, "attempt": attempt, "dir": f"entries/{SOURCE}", "entry_sha256": file_sha256(d / "entry.qll"),
         "summary_sha256": file_sha256(d / "summary.json"), "pairs_completed": 3, "operation": OPERATION,
         "check_calls": []}]})
    memory.append_jsonl(store / "fits.jsonl", {"name": f"{batch}-fit{k}", "batch": batch, "fit": k,
                                               "library_sha256": file_sha256(fit / "LIBRARY.json"),
                                               "entries_digest": tree_digest(fit / "entries")})
    memory.append_jsonl(store / "attempts.jsonl", {"attempt": attempt, "cve": SOURCE, "fit": k, "batch": batch,
                                                   "event": "finished", "decided": True, "admitted": admitted})
    return fit


def test_a_scored_schedule_takes_only_the_librarys_fits_k_of_its_batch(world, tmp_path):
    fit1, fit2 = _library_fit(world.paths, 1), _library_fit(world.paths, 2)
    s = st.schedule(world.paths, "s6", [CVE], [fit1, fit2], batch="main")
    assert (s["batch"], s["development"]) == ("main", False)
    with pytest.raises(SystemExit, match="names the library batch"):
        st.schedule(world.paths, "s6b", [CVE], [fit1, fit2])
    with pytest.raises(SystemExit, match="declares fit 1, not 2"):                    # the same fit twice
        st.schedule(world.paths, "s6c", [CVE], [fit1, fit1], batch="main")
    dev = st.dev_fit(tmp_path / "devfit", SOURCE, OPERATION)
    with pytest.raises(SystemExit, match="not the library's frozen fits"):            # a development fit
        st.schedule(world.paths, "s6d", [CVE], [dev, fit2], batch="main")
    assert st.schedule(world.paths, "dry", [CVE], [dev, dev], development=True)["development"]
    (fit2 / "LIBRARY.json").write_text((fit2 / "LIBRARY.json").read_text().replace("claude-sonnet-5-5", "other"))
    with pytest.raises(SystemExit, match="no freeze of fit 2"):                       # not what the library froze
        st.schedule(world.paths, "s6e", [CVE], [fit1, fit2], batch="main")


def test_an_entry_without_an_admitted_attempt_of_its_fit_is_refused(world):
    fit1, fit2 = _library_fit(world.paths, 1, "b"), _library_fit(world.paths, 2, "b", admitted=False)
    problems = st.fit_problems(world.paths, fit2, 2, "b")
    assert any("no admitted attempt" in p for p in problems) and any("admitted False" in p for p in problems)
    assert st.fit_problems(world.paths, fit1, 1, "b") == []
    assert st.fit_problems(world.paths, fit1, 1, "dev") != []                         # another batch, and a dev one


# -- a scratch run's tokens, finished or not (review S6R-008) --------------------------------------------------------------

def test_an_interrupted_scratch_run_still_charges_its_lift(world, monkeypatch):
    from lwt.budget import Caps, Ledger, Usage
    from lwt.schemas import BillingChannel
    ledger = Ledger(world.paths.ledger)

    def interrupted(seed_run, factored, run_id, *, paths):   # the lift settles 100 tokens, then the builder dies
        assert json.loads((d.dir / "controls" / "scratch.runs.json").read_text()) == [
            f"{run_id}-lift", f"{run_id}-lift2", run_id]
        inv = ledger.begin(run_id=f"{run_id}-lift", stage="stage6-scratch", provider="anthropic", harness="claude-code",
                           harness_version="x", channel=BillingChannel.SUBSCRIPTION, role="lift",
                           requested_model="m", caps=Caps())
        ledger.settle(inv, Usage(60, 0, 0, 40), returned_model="m")
        raise RuntimeError("the builder died before its summary")

    monkeypatch.setattr(st, "scratch_builder", lambda: interrupted)
    d = _draw(world)
    with pytest.raises(RuntimeError):
        st.run_draw(d, world.paths)
    m = st.run_draw(d, world.paths)                                       # the restart: never started again
    scratch = m["records"]["controls"]["scratch"]
    assert (scratch["status"], scratch["runs"]) == ("error", [f"{scratch['run_id']}-lift", f"{scratch['run_id']}-lift2",
                                                              scratch["run_id"]])
    assert m["tokens"][f"scratch:{scratch['run_id']}-lift"]["tokens"]["total"] == 100


def test_a_scratch_run_with_a_second_lift_is_charged_for_both_lifts(world, monkeypatch):
    """s6-library 6b21903: an unusable lift gets one re-lift (<run>-lift2), and the summary's `runs` lists every id
    the scratch used; the control is charged for all of them."""
    from lwt.budget import Caps, Ledger, Usage
    from lwt.schemas import BillingChannel
    ledger = Ledger(world.paths.ledger)

    def relifted(seed_run, factored, run_id, *, paths):
        for lift, n in ((f"{run_id}-lift", 100), (f"{run_id}-lift2", 50)):
            inv = ledger.begin(run_id=lift, stage="stage6-scratch", provider="anthropic", harness="claude-code",
                               harness_version="x", channel=BillingChannel.SUBSCRIPTION, role="lift",
                               requested_model="m", caps=Caps())
            ledger.settle(inv, Usage(n, 0, 0, 0), returned_model="m")
        st._write(paths.runs / run_id / "scratch_summary.json", {
            "run_id": run_id, "lift_run": f"{run_id}-lift", "lift_runs": [f"{run_id}-lift", f"{run_id}-lift2"],
            "runs": [f"{run_id}-lift", f"{run_id}-lift2", run_id], "rule": None, "stopped": None,
            "why": ["both lifts unusable"]})

    monkeypatch.setattr(st, "scratch_builder", lambda: relifted)
    m = st.run_draw(_draw(world), world.paths)
    scratch = m["records"]["controls"]["scratch"]
    run = scratch["run_id"]
    assert scratch["runs"] == [f"{run}-lift", f"{run}-lift2", run] and scratch["status"] == "no_rule"
    assert [m["tokens"][f"scratch:{r}"]["tokens"]["total"] for r in scratch["runs"]] == [100, 50, 0]


# -- review round 2 ---------------------------------------------------------------------------------------------------------

def test_matched_compute_keeps_a_rejected_bases_diagnostic_when_no_window_compiles(tmp_path):
    """S6R-004 (round 2): the base run accepted nothing, and neither continuation window compiled: the base's last
    compiled snapshot is exported as the rejected diagnostic, never null; an isolation violation still keeps nothing."""
    from lwt.qlcoder_continue import base_diagnostic
    q = _pack(tmp_path / "q")
    fb = _frozen(q, tmp_path / "fb")
    base = {"accepted": False, "iterations": [{"iteration": 1, "frozen": fb}, {"iteration": 2, "frozen": None}]}
    assert base_diagnostic(base) == fb and base_diagnostic({**base, "accepted": True}) is None
    summary = {"accepted": False, "final_query": None, "final_frozen": None, "base_frozen": fb, "error_kind": None,
               "max_iteration": 2, "upstream_error": None,
               "invocations": [{"phase": f"phase3_iter_{i}", "error_kind": None} for i in (3, 4)],
               "iterations": [{"iteration": i, "compiled": False, "success": False, "frozen": None} for i in (3, 4)]}
    (tmp_path / "s.json").write_text(json.dumps(summary))
    rec = st.query_record(tmp_path / "s.json", tmp_path / "o1")
    assert (rec["status"], rec["frozen"], rec["hash"]) == ("rejected", fb, fb["hash"])
    assert st.arm_status({"status": rec["status"]}) == "rejected_diagnostic"
    (tmp_path / "i.json").write_text(json.dumps({**summary, "error_kind": "isolation_violation"}))
    assert st.query_record(tmp_path / "i.json", tmp_path / "o2")["query"] is None


def test_matched_compute_retests_a_query_from_its_own_directory_in_the_pack(tmp_path):
    """S6R-003 (round 2): an accepted query in queries/ beside its LocalFlag.qll is restored there, under its own
    name, so the sibling import resolves when upstream evaluates it again."""
    from lwt.qlcoder_continue import restore_frozen
    pack = tmp_path / "results"
    (pack / "queries").mkdir(parents=True)
    (pack / "qlpack.yml").write_text("name: t/q\nversion: 0.0.1\n")
    (pack / "queries" / "answer.ql").write_text("import LocalFlag\nselect 1\n")
    (pack / "queries" / "LocalFlag.qll").write_text("predicate flag() { any() }\n")
    frozen = _frozen(pack / "queries" / "answer.ql", tmp_path / "frozen")
    assert Path(frozen["query"]) == tmp_path / "frozen" / "queries" / "query.ql"
    out = tmp_path / "out"
    out.mkdir()
    q = restore_frozen(frozen, out, "answer.ql")
    assert q == out / "queries" / "answer.ql" and q.read_text() == "import LocalFlag\nselect 1\n"
    assert (q.parent / "LocalFlag.qll").read_text() == "predicate flag() { any() }\n"


def test_arms_naming_the_same_pack_share_one_compile_retry_and_later_checks_reuse_it(world):
    """S6R-006 (round 2): without an offer, the learned arm names the original's pack. Its build compile timed out;
    that pack is retried once, before the ladders are selected (the original is a candidate; review V2-012), both arms
    take the result at the freeze check, and no check compiles it again."""
    from lwt.codeql_runner import CodeQLError
    from lwt.schemas import ErrorKind
    calls = []

    def hook(query):                                      # the original's pack: a timeout at build, then it compiles
        if "/original/" in str(query):
            calls.append(str(query))
            if len(calls) == 1:
                raise CodeQLError("query compile timed out", ErrorKind.QUERY_TIMEOUT)
    world.fake.hook, world.fake.consistency = hook, "unknown"
    d = _draw(world)
    m = st.run_draw(d, world.paths)
    assert m["status"] == "fallback" and m["arms"]["learned"]["query"] == m["arms"]["original"]["query"]
    assert (m["arms"]["original"]["compiles"], m["arms"]["learned"]["compiles"]) == (None, None) and len(calls) == 2
    first = st.freeze_check(world.paths, "dev")             # fails: the factoring diff is not read yet
    assert not first["ok"] and len(calls) == 2
    table = first["draws"][d.label]["arms"]
    assert table["original"] and table["learned"] == table["original"]
    attempts = [json.loads(x) for x in (d.dir / "compiles.jsonl").read_text().splitlines()]
    assert [(x["arm"], x["compiles"]) for x in attempts] == [("original", True)]
    st.read_diff(world.paths, "dev", CVE, 1, "accepted")
    assert st.freeze_check(world.paths, "dev")["ok"] and len(calls) == 2       # the recorded retry is reused


def test_a_restart_must_ask_for_the_schedules_own_mode_and_batch(world):
    """S6R-007 (round 2): reopening a development schedule as a scored one (or another batch) is refused."""
    fit1, fit2 = _library_fit(world.paths, 1), _library_fit(world.paths, 2)
    st.schedule(world.paths, "dry", [CVE], [fit1, fit2], development=True)
    with pytest.raises(SystemExit, match="is a development schedule"):
        st.schedule(world.paths, "dry", [CVE], [fit1, fit2], batch="main")
    assert st.schedule(world.paths, "dry", [CVE], [fit1, fit2], development=True)["development"]
    st.schedule(world.paths, "s6", [CVE], [fit1, fit2], batch="main")
    with pytest.raises(SystemExit, match="is a scored schedule"):
        st.schedule(world.paths, "s6", [CVE], [fit1, fit2], development=True)
    with pytest.raises(SystemExit, match=r"\(batch main\), not the scored one asked for \(batch other\)"):
        st.schedule(world.paths, "s6", [CVE], [fit1, fit2], batch="other")
    assert st.schedule(world.paths, "s6", [CVE], [fit1, fit2], batch="main")["batch"] == "main"


def test_a_rejected_control_stays_rejected_in_the_record_when_its_query_is_unavailable(world):
    """S6-SCORE-003 (writer side): the Stage 5 control's synthesis was rejected, and its diagnostic's compile timed
    out at build and on the freeze's retry. Its arm is unavailable, and the record still says the synthesis was
    rejected, so the scorer leaves the target's end-to-end verdict undecided."""
    from lwt.codeql_runner import CodeQLError
    from lwt.schemas import ErrorKind

    def hook(query):
        if "/controls/simple_memory_stage5/" in str(query):
            raise CodeQLError("query compile timed out", ErrorKind.QUERY_TIMEOUT)
    world.fake.accepted, world.fake.hook = False, hook
    d = _draw(world)
    m = st.run_draw(d, world.paths)
    assert m["record"]["synthesis"] == {"original": "rejected", "simple_memory_stage5": "rejected",
                                        "matched_compute": "rejected"}
    st.read_diff(world.paths, "dev", CVE, 1, "accepted")
    assert st.freeze_check(world.paths, "dev")["unavailable"] == {
        d.label: {"simple_memory_stage5": "does not compile: query compile timed out"}}
    (record,) = st.records(world.paths, "dev", world.tmp / "bundle")
    assert record["arms"]["simple_memory_stage5"] is None
    assert record["arm_status"]["simple_memory_stage5"].startswith("unavailable (")
    assert record["synthesis"]["simple_memory_stage5"] == "rejected"           # not lost to availability


def test_the_synthesis_outcome_of_each_qlcoder_arm(world):
    m = st.run_draw(_draw(world), world.paths)
    assert m["record"]["synthesis"] == dict.fromkeys(st.SYNTHESIZED, "accepted")
    assert st.synthesis_outcome({"status": "not_run"}) is None                 # a control that never started
    assert st.synthesis_outcome({"status": "error", "terminal": {"status": "failed", "error_kind": "harness"}}) == \
        "rejected"


def test_the_record_names_only_qlcoder_runs_that_started_each_accepted_or_rejected(world):
    """The scorer's shape: arm -> "accepted" or "rejected". A draw whose QLCoder run left nothing runs no control, so
    only the original appears, as rejected."""
    d = _draw(world)
    (d.dir).mkdir(parents=True)
    (d.dir / "synthesis.run").write_text("t-lost\n")         # started, and it left no summary
    m = st.run_draw(d, world.paths)
    assert m["status"] == "no_query" and m["record"]["synthesis"] == {"original": "rejected"}
    assert set(m["record"]["synthesis"].values()) <= {"accepted", "rejected"}


# -- development options: a seeded synthesis, skipped controls -------------------------------------------------------------

def _seed_run(paths, run_id: str = "t-seed", **kw) -> str:
    """An existing accepted condition-Q QLCoder run on the stand-in target, with its frozen pack."""
    q = _pack(paths.runs / run_id / "results")
    frozen = _frozen(q, paths.runs / run_id / "frozen" / "iter-1")
    st._write(paths.runs / run_id / "run_summary.json", {
        "run_id": run_id, "cve": CVE, "condition": "Q", "harness": "claude-code", "model": "claude-sonnet-5-5",
        "accepted": True, "accepted_iteration": 1, "final_query": str(q), "final_frozen": frozen, "error_kind": None,
        "max_iteration": 10, "iterations": [{"iteration": 1, "query_path": str(q), "compiled": True, "success": True,
                                             "frozen": frozen}], "invocations": [], **kw})
    return run_id


def test_a_development_draw_can_take_an_existing_run_as_its_synthesis_and_skip_the_controls(world):
    seed = _seed_run(world.paths)
    st.schedule(world.paths, "seeded", [CVE], [world.fit], development=True, seeds={CVE: seed}, controls=False)
    (d,) = st.draws(world.paths, "seeded")
    m = st.run_draw(d, world.paths)
    s = m["records"]["synthesis"]
    assert (s["run_id"], s["seeded_from"], s["status"]) == (seed, seed, "accepted")
    assert world.fake.cmds == [] and world.fake.scratch == []                 # no QLCoder run, no control started
    assert world.fake.factored[0][0] == seed and m["status"] == "scored" and m["run_status"] == "complete"
    assert {m["arms"][c]["status"] for c in st.CONTROLS} == {"not_run"}
    assert all(m["arms"][a]["compiles"] for a in ("original", *st.SWAPS))
    assert m["record"]["synthesis"] == {"original": "accepted"}
    st.read_diff(world.paths, "seeded", CVE, 1, "accepted")
    assert st.freeze_check(world.paths, "seeded")["ok"]


def test_seeds_and_skipped_controls_are_for_development_schedules_and_seeds_are_checked(world):
    fit1, fit2 = _library_fit(world.paths, 1), _library_fit(world.paths, 2)
    with pytest.raises(SystemExit, match="development schedules only"):
        st.schedule(world.paths, "s6", [CVE], [fit1, fit2], batch="main", controls=False)
    with pytest.raises(SystemExit, match="development schedules only"):
        st.schedule(world.paths, "s6", [CVE], [fit1, fit2], batch="main", seeds={CVE: "t-x"})
    bad = _seed_run(world.paths, "t-bad", accepted=False)
    st.schedule(world.paths, "dry", [CVE], [world.fit], development=True, seeds={CVE: bad})
    (d,) = st.draws(world.paths, "dry")
    with pytest.raises(SystemExit, match="not an accepted condition-Q run"):
        st.run_draw(d, world.paths)


# -- the operator's disposition, cuts, the bundle and the assembled export (pre-launch review) ---------------------------

def test_a_rejected_factoring_diff_exports_an_integration_failure_with_the_original_and_its_own_controls(world):
    """S6-PL-007: the operator rejects a diff the automated gate accepted. The draw is an integration failure; no arm
    built on the factored host is exported; the original query and the controls that make their own queries are."""
    from lwt import stage6_scoring as scoring
    d = _draw(world)
    m = st.run_draw(d, world.paths)
    f = json.loads((d.dir / "factoring.json").read_text())
    st._write(d.dir / "factoring.read.json", {"diff": f["diff"]["path"], "hash": f["diff"]["hash"], "at": "t"})
    assert any("no disposition" in p for p in st.freeze_check(world.paths, "dev")["problems"])
    with pytest.raises(SystemExit):
        st.read_diff(world.paths, "dev", CVE, 1, "rejected")                     # a rejection says why
    st.read_diff(world.paths, "dev", CVE, 1, "rejected", "the extraction also moved the sink")
    assert st.freeze_check(world.paths, "dev")["ok"]
    (record,) = st.records(world.paths, "dev", world.tmp / "bundle")
    own = ("original", "simple_memory_stage5", "matched_compute")
    assert record["status"] == "integration_failure" and record["offer"] == m["record"]["offer"]
    assert {a: record["arms"][a] for a in own} == {a: m["arms"][a]["query"] for a in own} and all(
        scoring.run_query(record, a) for a in own)
    assert all(record["arms"][a] is None and record["arm_status"][a] == "not_built" and
               scoring.run_query(record, a) is None for a in st.NOT_FACTORED)
    assert "rejected the factoring diff (the extraction also moved the sink)" in record["note"]
    assert m["record"]["ladders"]["v2"]["selected"] == "scoped_union"            # selected before the reading ...
    assert {k: (x["selected"], x["tests"]) for k, x in record["ladders"].items()} == {
        "v2": ("original", []), "v2_top1": ("original", []), "gated_builtin": ("original", [])}   # ... once rejected
    assert "the operator rejected the factoring diff" in record["ladders"]["v2"]["why"]
    frozen = json.loads((st.root(world.paths, "dev") / "freeze.json").read_text())
    assert frozen["draws"][d.label]["diff_reading"]["disposition"] == "rejected"
    with pytest.raises(SystemExit):
        st.read_diff(world.paths, "dev", CVE, 1, "accepted")                     # frozen: the disposition stands


def test_a_cut_second_draw_is_never_started_and_the_freeze_names_it(world, tmp_path):
    fit2 = tmp_path / "fit2"
    _entry(fit2, "e-plexus-utils", SOURCE)
    st.schedule(world.paths, "two", [CVE], [world.fit, fit2], development=True)
    with pytest.raises(SystemExit):
        st.cut(world.paths, "two", 1, "x")                                        # §8 cuts only a second draw
    assert st.cut(world.paths, "two", 2, "out of time")["started"] is False
    assert [m["draw"] for m in st.lane(world.paths, "two", CVE)] == [1]
    assert not (st.draws(world.paths, "two")[1].dir / "synthesis.run").exists()
    st.read_diff(world.paths, "two", CVE, 1, "accepted")
    check = st.freeze_check(world.paths, "two")
    assert check["ok"] and [(c["label"], c["why"]) for c in check["cut"]] == [(f"{CVE} draw 2", "out of time")]
    assert [r["draw"] for r in st.records(world.paths, "two", tmp_path / "bundle")] == [1]
    with pytest.raises(SystemExit):
        st.cut(world.paths, "two", 2, "again")                                   # frozen


SECOND, BACKUP = "CVE-2018-1002202", "CVE-2018-1002200"      # development stand-ins for goomph and karaf


def _three_schedules(world, tmp_path, cut: str | None = None) -> None:
    """mpxj, goomph and karaf's schedules, one target each (development stand-ins), every draw run (CUT's second draw
    cut before it starts) and its diff accepted."""
    for cve in (SECOND, BACKUP):
        _subject(world.paths, cve)
    fit2 = tmp_path / "fit2"
    _entry(fit2, "e-plexus-utils", SOURCE)
    for name, cve in (("s-primary", CVE), ("s-second", SECOND), ("s-backup", BACKUP)):
        st.schedule(world.paths, name, [cve], [world.fit, fit2], development=True)
        if name == cut:
            st.cut(world.paths, name, 2, "§8: the cut line")
        for m in st.lane(world.paths, name, cve):
            if m["records"]["factoring"]["status"] == "accepted":
                st.read_diff(world.paths, name, cve, m["draw"], "accepted")


def _switch(tmp_path, cve: str, decision: str = st.QUALIFIES, at: str = st.SWITCH_AT) -> Path:
    """A switch record as scripts/stage6_switch.py writes it (the fields assembly reads)."""
    p = tmp_path / "switch" / f"{cve}-{decision.replace(' ', '-')}-{at[:13]}.json"
    p.parent.mkdir(exist_ok=True)
    p.write_text(json.dumps({"cve": cve, "at": at, "observed": at, "decision": decision}))
    return p


SCHEDULES = ["s-primary", "s-second", "s-backup"]                  # mpxj, goomph and karaf's stand-ins, in order


def test_every_qualifying_target_is_exported_three_of_them_with_the_backups_cut_draw(world, tmp_path, monkeypatch):
    """D-073, amendment 2: mpxj, goomph and karaf all qualify at the cutoff, and karaf's second draw was cut (§8). The
    export holds the three targets in the schedules' order, with every draw but the cut one; nothing is superseded;
    the scorer's report decides the three."""
    from lwt import stage6_scoring as scoring
    _three_schedules(world, tmp_path, cut="s-backup")
    bundle = tmp_path / "bundle"
    records = [_switch(tmp_path, c) for c in (BACKUP, CVE, SECOND)]                  # in any order
    rec = st.assemble(world.paths, switch=records, schedules=SCHEDULES, backup="s-backup", out=bundle)
    rows = [json.loads(x) for x in (bundle / "draws.jsonl").read_text().splitlines()]
    assert [(r["target"], r["draw"]) for r in rows] == [(CVE, 1), (CVE, 2), (SECOND, 1), (SECOND, 2), (BACKUP, 1)]
    assert json.loads((bundle / "targets.json").read_text()) == [{"target": c, "cve": c} for c in (CVE, SECOND, BACKUP)]
    assert [e["schedule"] for e in rec["exported"]] == SCHEDULES and rec["audit"]["superseded"] == []
    assert [(s["cve"], s["decision"]) for s in rec["switch"]] == [(c, st.QUALIFIES) for c in (CVE, SECOND, BACKUP)]
    assert [s["sha256"] for s in rec["switch"]] == [file_sha256(records[i]) for i in (1, 2, 0)]
    assert [(c["schedule"], c["draw"]) for c in rec["cut"]] == [("s-backup", 2)] and rec["draws"] == 5
    assert rec["audit"]["superseded_target_run_tokens"] == 0
    assert json.loads((bundle / "assembly.json").read_text()) == json.loads(json.dumps(rec))
    monkeypatch.setattr(scoring, "spec_for", lambda cve, root: (_ for _ in ()).throw(FileNotFoundError(cve)))
    monkeypatch.setenv("LWT_DATA_ROOT", str(world.paths.data))
    assert scoring.main(["report", str(bundle / "draws.jsonl"), "--out", str(bundle / "report.md"), "--schedule",
                         str(bundle / "targets.json"), "--decisions", str(bundle / "decisions.json")]) == 0
    decided = json.loads((bundle / "decisions.json").read_text())
    assert [d["target"] for d in decided] == [CVE, SECOND, BACKUP]
    assert [sorted(d["draws"]) for d in decided] == [["1", "2"]] * 3      # karaf's cut draw is scheduled, undecided
    assert decided[2]["draws"]["2"]["status"] is None
    with pytest.raises(SystemExit):
        st.assemble(world.paths, switch=records, schedules=SCHEDULES, backup="s-backup", out=bundle)   # written once


def test_a_target_that_does_not_qualify_is_superseded_and_karaf_needs_no_absence(world, tmp_path, monkeypatch):
    """D-073, amendment 2: goomph does not qualify. mpxj and karaf are exported, karaf whatever goomph's state; goomph's
    work and costs stay in the audit; the scorer refuses goomph's records beside the export."""
    from lwt import stage6_scoring as scoring
    from lwt.budget import Caps, Ledger, Usage
    from lwt.schemas import BillingChannel
    _three_schedules(world, tmp_path)
    superseded = (st.draws(world.paths, "s-second")[0].dir / "synthesis.run").read_text().strip()
    ledger = Ledger(world.paths.ledger)
    inv = ledger.begin(run_id=superseded, stage=st.STAGE_TARGET, provider="anthropic", harness="claude-code",
                       harness_version="x", channel=BillingChannel.SUBSCRIPTION, role="experiment",
                       requested_model="m", caps=Caps())
    ledger.settle(inv, Usage(60, 0, 0, 40), returned_model="m")
    bundle = tmp_path / "bundle"
    records = [_switch(tmp_path, CVE), _switch(tmp_path, SECOND, "does not qualify"), _switch(tmp_path, BACKUP)]
    rec = st.assemble(world.paths, switch=records, schedules=SCHEDULES, backup="s-backup", out=bundle)
    assert json.loads((bundle / "targets.json").read_text()) == [{"target": c, "cve": c} for c in (CVE, BACKUP)]
    (audit,) = rec["audit"]["superseded"]
    assert (audit["schedule"], audit["target"], audit["frozen"], [d["manifest"]["run_status"] for d in audit["draws"]]
            ) == ("s-second", SECOND, False, ["complete", "complete"])
    assert audit["draws"][0]["runs"][superseded]["tokens"]["total"] == 100
    assert rec["audit"]["superseded_target_run_tokens"] == 100 and rec["cut"] == []
    assert [s["decision"] for s in rec["switch"]] == [st.QUALIFIES, "does not qualify", st.QUALIFIES]
    assert rec["bundle"]["draws.jsonl"] == file_sha256(bundle / "draws.jsonl")
    rows = [json.loads(x) for x in (bundle / "draws.jsonl").read_text().splitlines()]
    goomph = json.loads((st.draws(world.paths, "s-second")[0].dir / "manifest.json").read_text())["record"]
    with pytest.raises(ValueError, match="unscheduled"):                       # what the assembly avoids
        scoring.load_targets(world.paths, [*rows, goomph], schedule=[{"target": c, "cve": c} for c in (CVE, BACKUP)])


def test_assembly_needs_one_record_per_schedule_for_the_cutoff_and_a_qualifying_target(world, tmp_path):
    _three_schedules(world, tmp_path)
    bundle = tmp_path / "bundle"
    good = [_switch(tmp_path, c) for c in (CVE, SECOND, BACKUP)]
    late = _switch(tmp_path, BACKUP, at="2026-11-27T13:00:00+08:00")                    # another cutoff
    for switch, schedules, why in (
            ([*good[:2], late], SCHEDULES, "different cutoffs"),
            (good[:2], SCHEDULES, "needs one switch record"),                          # karaf has none
            (good, SCHEDULES[:2], "needs one switch record"),                          # a record without a schedule
            ([*good, good[0]], SCHEDULES, "two switch records"),
            (good, [SCHEDULES[0], *SCHEDULES], "named twice"),
            ([*good[:2], _switch(tmp_path, BACKUP, "keep")], SCHEDULES, "unknown switch decision")):  # pre-D-073
        with pytest.raises(SystemExit, match=why):
            st.assemble(world.paths, switch=switch, schedules=schedules, out=bundle,
                        backup="s-backup" if "s-backup" in schedules else None)
    with pytest.raises(SystemExit, match="not among the schedules"):
        st.assemble(world.paths, switch=good[:2], schedules=SCHEDULES[:2], backup="s-backup", out=bundle)
    assert not bundle.exists()


def test_the_cutoff_is_the_switch_records_own_and_another_than_fridays_needs_d074(world, tmp_path):
    """Amendment 4 (D-074): the switch records share one cutoff, which assembly.json records. A cutoff other than Fri 27
    Nov 12:00 needs --cutoff-decision D-074; records for different cutoffs, or another decision, are refused."""
    _three_schedules(world, tmp_path)
    bundle, early = tmp_path / "bundle", "2026-11-23T18:45:00+08:00"
    records = [_switch(tmp_path, c, at=early) for c in (CVE, SECOND, BACKUP)]
    for switch, decision, why in ((records, None, "needs --cutoff-decision D-074"),
                                  (records, "D-073", "unknown cutoff decision"),
                                  ([*records[:2], _switch(tmp_path, BACKUP)], "D-074", "different cutoffs")):
        with pytest.raises(SystemExit, match=why):
            st.assemble(world.paths, switch=switch, schedules=SCHEDULES, backup="s-backup", out=bundle,
                        cutoff_decision=decision)
    assert not bundle.exists()
    rec = st.assemble(world.paths, switch=records, schedules=SCHEDULES, backup="s-backup", out=bundle,
                      cutoff_decision="D-074")
    assert (rec["cutoff"], rec["cutoff_decision"]) == (early, "D-074") and len(rec["exported"]) == 3
    assert json.loads((bundle / "assembly.json").read_text())["cutoff"] == early


def test_with_no_qualifying_target_an_audit_only_fallback_record_replaces_the_export(world, tmp_path):
    """Review S6-A2-003: no target qualifies. OUT gets only the dated fallback record: the three switch records' hashes
    and every schedule's draws with their settled target-run tokens and unresolved usage (never counted as zero).
    Nothing is scored: predict refuses the folder."""
    from lwt.budget import Caps, Ledger, Usage
    from lwt.schemas import BillingChannel
    _three_schedules(world, tmp_path)
    ledger = Ledger(world.paths.ledger)

    def invocation(name: str) -> str:
        run = (st.draws(world.paths, name)[0].dir / "synthesis.run").read_text().strip()
        return ledger.begin(run_id=run, stage=st.STAGE_TARGET, provider="anthropic", harness="claude-code",
                            harness_version="x", channel=BillingChannel.SUBSCRIPTION, role="experiment",
                            requested_model="m", caps=Caps())
    ledger.settle(invocation("s-primary"), Usage(60, 0, 0, 40), returned_model="m")
    ledger.settle(invocation("s-second"), Usage(5, 0, 0, 5), returned_model="m")
    lost = invocation("s-backup")
    ledger.settle(lost, None, returned_model=None)                                    # its usage never arrived
    records = [_switch(tmp_path, c, "does not qualify") for c in (CVE, SECOND, BACKUP)]
    bundle = tmp_path / "bundle"
    rec = st.assemble(world.paths, switch=records, schedules=SCHEDULES, backup="s-backup", out=bundle)
    assert [p.name for p in bundle.iterdir()] == [st.FALLBACK]                       # no draws, schedule or assembly
    assert json.loads((bundle / st.FALLBACK).read_text()) == json.loads(json.dumps(rec))
    assert rec["at"] and rec["cutoff"] == st.SWITCH_AT and "no target qualified" in rec["fallback"]
    assert [s["sha256"] for s in rec["switch"]] == [file_sha256(p) for p in records]
    audit = rec["audit"]
    assert [(s["schedule"], len(s["draws"])) for s in audit["superseded"]] == [(n, 2) for n in SCHEDULES]
    assert (audit["superseded_target_run_tokens"], audit["unresolved_invocations"]) == (110, [lost])
    with pytest.raises(SystemExit, match="already holds"):                            # written once
        st.assemble(world.paths, switch=records, schedules=SCHEDULES, backup="s-backup", out=bundle)
    with pytest.raises(SystemExit, match="nothing is scored"):
        st.predict(world.paths, bundle)


def test_only_the_backup_targets_second_draw_may_be_cut(world, tmp_path):
    _three_schedules(world, tmp_path, cut="s-second")
    with pytest.raises(SystemExit, match="cuts only the backup"):
        st.assemble(world.paths, switch=[_switch(tmp_path, c) for c in (CVE, SECOND, BACKUP)], schedules=SCHEDULES,
                    backup="s-backup", out=tmp_path / "bundle")


def _fake_predict(monkeypatch) -> list[list[str]]:
    """The scorer's `predict` faked: one prediction record per call, appended to its --out; its `report` is real."""
    from lwt import stage6_scoring
    calls, real = [], stage6_scoring.main

    def main(argv):
        if argv[0] != "predict":
            return real(argv)
        calls.append(argv)
        arm, query = argv[argv.index("--arm") + 1].split("=", 1)
        with Path(argv[argv.index("--out") + 1]).open("a") as f:
            f.write(json.dumps({"target": argv[argv.index("--target") + 1], "cve": argv[argv.index("--cve") + 1],
                                "draw": int(argv[argv.index("--draw") + 1]), "arm": arm, "case": "reference-vulnerable",
                                "query": query, "method": None, "error_kind": "query_compile"}) + "\n")
        return 0
    monkeypatch.setattr(stage6_scoring, "main", main)
    return calls


def test_prediction_leaves_out_a_target_without_a_spec_and_publishes_only_a_complete_file(tmp_path, monkeypatch):
    """S6-PL-009: a target without an evaluator spec is recorded with its reason and the others are predicted; with
    none left, the file is empty. S6-PL-002: predictions.jsonl appears only once every draw is predicted."""
    calls = _fake_predict(monkeypatch)
    paths = LwtPaths(repo=tmp_path / "repo", data=tmp_path / "data")       # an empty evaluator registry
    zip4j, bundle = "CVE-2018-1002202", tmp_path / "bundle"                  # a development subject: a built-in spec
    st.write_bundle(bundle, [draw_record(CVE, CVE, 1, "scored", arms={"original": "/q/a.ql"}),
                             draw_record(zip4j, zip4j, 1, "fallback", arms={"original": "/q/b.ql", "scratch": None,
                                                                            "learned": "/q/b.ql"}),
                             draw_record(zip4j, zip4j, 2, "no_query", arms={"original": None})], [CVE, zip4j])
    (bundle / "predictions.jsonl.partial").write_text("left by a run that stopped\n")
    rec = st.predict(paths, bundle)
    assert calls == [["predict", "--cve", zip4j, "--draw", "1", "--target", zip4j, "--arm", "original=/q/b.ql",
                      "--arm", "learned=/q/b.ql", "--out", str(bundle / "predictions.jsonl.partial")]]
    assert (rec["evaluated"], rec["predictions"], list(rec["unavailable"])) == ([f"{zip4j} draw 1"], 1, [CVE])
    assert rec["unavailable"][CVE].startswith("no spec")
    assert json.loads((bundle / "predict.json").read_text())["unavailable"] == rec["unavailable"]
    assert len((bundle / "predictions.jsonl").read_text().splitlines()) == 1        # the stale partial file is gone
    assert not (bundle / "predictions.jsonl.partial").exists()
    with pytest.raises(SystemExit):
        st.predict(paths, bundle)                                                      # made once
    none = tmp_path / "none"
    st.write_bundle(none, [draw_record(CVE, CVE, 1, "scored", arms={"original": "/q/a.ql"})], [CVE])
    assert st.predict(paths, none)["evaluated"] == [] and (none / "predictions.jsonl").read_text() == ""


def test_a_prediction_run_that_fails_part_way_publishes_nothing(tmp_path, monkeypatch):
    from lwt import stage6_scoring
    calls = _fake_predict(monkeypatch)
    fake = stage6_scoring.main

    def second_fails(argv):
        if argv[0] == "predict" and len(calls) == 1:
            raise RuntimeError("CodeQL failed")
        return fake(argv)
    monkeypatch.setattr(stage6_scoring, "main", second_fails)
    paths, zip4j, bundle = LwtPaths(repo=tmp_path / "repo", data=tmp_path / "data"), "CVE-2018-1002202", tmp_path / "b"
    st.write_bundle(bundle, [draw_record(zip4j, zip4j, k, "scored", arms={"original": "/q/b.ql"}) for k in (1, 2)],
                    [zip4j])
    with pytest.raises(RuntimeError):
        st.predict(paths, bundle)
    assert not (bundle / "predictions.jsonl").exists()                             # the report cannot read a part
    monkeypatch.setattr(stage6_scoring, "main", fake)
    assert st.predict(paths, bundle)["predictions"] == 2                            # run again: it starts over


# -- the runbook (docs/STAGE6_RUNBOOK.md; pre-launch review round 2) ------------------------------------------------------

RUNBOOK = REPO_ROOT / "docs" / "STAGE6_RUNBOOK.md"


def _runbook_commands() -> list[str]:
    """The runbook's indented lines (what the freeze manifest records as the frozen commands), each line that ends in
    a backslash joined to the next."""
    out, cmd = [], ""
    for line in RUNBOOK.read_text().splitlines():
        if line.startswith("    ") and line.strip():
            cmd += line.strip()
            if cmd.endswith("\\"):
                cmd = cmd[:-1].rstrip() + " "
            else:
                out.append(cmd)
                cmd = ""
    return out


def test_the_runbook_prepares_labels_from_launch_and_scores_only_after_assembly_and_final_labels():
    """The order the reviews ask for (S6-PL-002 to S6-PL-004, S6-PL-012): the label chains start at launch beside the
    target schedules, before the switch; then assembly, the pre-scoring record, the guarded label commands (the
    chains' state, the agreement, the operator's view, the final disposition), predict (which must succeed before
    report), Stage 7 with the registry, then the tables. No step tells the operator to run a label builder again."""
    cmds = _runbook_commands()
    text = "\n".join(cmds)
    order = ["stage6_freeze_manifest.py --approved-at", "lwt.stage6_target run --name stage6-mpxj",
             'lwt.stage6_labels run --cve "$GOOMPH"', "stage6_switch.py", "lwt.stage6_target freeze-check",
             "lwt.stage6_target assemble", "stage6_freeze_manifest.py --pre-scoring", "lwt.stage6_labels status",
             "lwt.stage6_labels agreement", "lwt.stage6_labels drops", "--show-disagreements", "--final",
             "lwt.stage6_target predict", "lwt.stage6_scoring report", "lwt.evaluate", "make_tables.py"]
    assert [text.index(k) for k in order] == sorted(text.index(k) for k in order)
    launch = text[text.index("lwt.stage6_target run --name stage6-mpxj"):text.index("stage6_switch.py")]
    assert all(f'lwt.stage6_labels run --cve "${v}"' in launch for v in ("GOOMPH", "MPXJ", "KARAF"))  # A: karaf too
    assert launch.count("lwt.stage6_target run --name") == 3
    label = [c for c in cmds if "lwt.stage6_labels" in c and " run " not in c]
    assert all('--bundle "$OUT"' in c for c in label) and len(label) == 5         # §7: the exported subjects (D-073)
    (switch,) = [c for c in cmds if "stage6_switch.py" in c]                      # §3: every target's record
    assert all(f'--cve "${v}"' in switch for v in ("MPXJ", "GOOMPH", "KARAF"))
    doc = " ".join(RUNBOOK.read_text().split())
    assert "Its exit 1 is terminal" in doc and "neither the builder nor the chain is run again" in doc     # S6-PL-012
    assert "The builder's exit 75 is resumable" in doc and "--from builder" in doc
    assert all(c.startswith(("export ", "python ", "setsid ", "less ", "(cd ")) or c.split("=")[0].isupper()
               for c in cmds)                       # every indented line is a command, as the freeze manifest reads it
    (scoring,) = [c for c in cmds if "lwt.stage6_target predict" in c]
    assert scoring.startswith("setsid --wait python -m lwt.stage6_target predict --bundle \"$OUT\" && python -m "
                              "lwt.stage6_scoring report") and not scoring.endswith("&")   # never in the background
    assert 'python -m lwt.evaluate --out reports/ --stage6 "$OUT" --labels private_evaluation --until "$UNTIL"' in cmds
    assert cmds[-1].startswith('(cd "$REPORT" && python3 -I report/tables/make_tables.py --bundle "$OUT"')
    assert cmds[-1].endswith('--until "$UNTIL")')                    # amendment 5: both read the ledger as of UNTIL
    (until,) = [c for c in cmds if c.startswith("UNTIL=")]
    assert until.split()[0] == "UNTIL=2026-11-23T09:45:00+00:00"    # in UTC: the evaluator compares it as text


def _assignments(line: str, env: dict[str, str], keep: set[str] = frozenset()) -> None:
    """The shell assignments on LINE (NAME=value ...), expanded in ENV, except the names in KEEP."""
    import shlex
    from string import Template
    for tok in shlex.split(line.removeprefix("export "), comments=True):
        name, value = tok.split("=", 1)
        if name not in keep:
            env[name] = Template(value).safe_substitute(env)


def _runner_argv(cmd: str, env: dict[str, str], module: str = "lwt.stage6_target") -> list[str]:
    """A runbook line's `python -m MODULE` command as the module's argv, its variables expanded in ENV."""
    import shlex
    from string import Template
    part = next(p for p in cmd.split("&&") if module in p)
    words = shlex.split(part, comments=True)
    words = words[words.index(module) + 1:]
    end = next((i for i, w in enumerate(words) if w in (">", "<", "&", "2>&1")), len(words))
    return [Template(w).safe_substitute(env) for w in words[:end]]


@pytest.mark.parametrize("goomph_qualifies", [True, False])
def test_the_runbooks_own_runner_commands_run_in_its_order_on_synthetic_schedules(world, monkeypatch, goomph_qualifies):
    """A dry check of the runbook's order: its `lwt.stage6_target` and `lwt.stage6_labels` lines, executed in order
    through the modules' command lines with development stand-ins for mpxj, goomph and karaf on two library fits, all
    three started at launch (option A, D-072), the lanes in process, every label step's command faked (the mpxj
    stand-in's label builder ends without a spec), synthetic switch records for the runbook's cutoff, and the scorer's
    predict faked. D-073, amendment 2: every target that qualifies is exported. Either all three qualify, or goomph
    does not, and karaf's second draw is cut while its lane runs (§4). Scoring is refused until the final label
    disposition."""
    from lwt import challenges as ch
    from lwt import stage6_labels as sl
    from lwt import stage6_scoring
    cmds = _runbook_commands()
    for cve in (SECOND, BACKUP):
        _subject(world.paths, cve)
    _library_fit(world.paths, 1), _library_fit(world.paths, 2)
    env = {"LWT_DATA_ROOT": str(world.paths.data), "MPXJ": CVE, "GOOMPH": SECOND, "KARAF": BACKUP}
    for c in cmds[:next(i for i, c in enumerate(cmds) if c.startswith("python"))]:      # the header's variables
        _assignments(c, env, keep=set(env))
    monkeypatch.setattr(sl, "_call", lambda cmd: int("scripts/stage6_label_builder.py" in cmd and CVE in cmd))
    monkeypatch.setenv("LWT_DATA_ROOT", env["LWT_DATA_ROOT"])
    registry = world.tmp / "repo" / "private_evaluation"            # the commands' evaluator registry, in tmp
    monkeypatch.setattr(LwtPaths, "from_env", classmethod(lambda cls: LwtPaths(repo=registry.parent,
                                                                               data=world.paths.data)))
    real_popen, after_draw = st.subprocess.Popen, {}

    class Lane:                                   # the driver's lane process, run in this process when waited for
        def __init__(self, cmd):
            self.cmd = cmd

        def wait(self):
            st.lane(world.paths, self.cmd[self.cmd.index("--name") + 1], self.cmd[self.cmd.index("--target") + 1])
            return 0

    monkeypatch.setattr(st.subprocess, "Popen",
                        lambda cmd, *a, **kw: Lane(cmd) if "lane" in cmd else real_popen(cmd, *a, **kw))
    real_run_draw = st.run_draw

    def run_draw(d, paths, code=None):            # an operator's step taken while a lane runs
        m = real_run_draw(d, paths, code)
        if step := after_draw.pop((d.name, d.k), None):
            step()
        return m
    monkeypatch.setattr(st, "run_draw", run_draw)

    def runner(key: str) -> list[str]:
        return _runner_argv(next(c for c in cmds if key in c), env)

    def read_diffs(name: str) -> None:            # §2: the accepted template, for every draw with an accepted factoring
        template = runner("--disposition accepted")
        for d in st.draws(world.paths, name):
            if (st._json(d.dir / "factoring.json") or {}).get("status") == "accepted":     # a cut draw has none
                argv = list(template)
                for flag, value in (("--name", name), ("--target", d.cve), ("--draw", str(d.k))):
                    argv[argv.index(flag) + 1] = value
                assert st.main(argv) == 0

    def labels(c: str) -> int:
        return sl.main(_runner_argv(c, env, "lwt.stage6_labels"))

    if not goomph_qualifies:                      # §4: karaf's second draw cut while its lane runs
        after_draw[("stage6-karaf", 1)] = lambda: st.main(runner("lwt.stage6_target cut"))
    for c in [c for c in cmds if "lwt.stage6_target run --name" in c]:            # §1: all three, option A
        assert st.main(_runner_argv(c, env)) == 0
    for c in [c for c in cmds if "lwt.stage6_labels run --cve" in c]:
        assert labels(c) == (1 if '"$MPXJ"' in c else 0)                         # the stand-in's spec is unavailable
    for name in ("stage6-mpxj", "stage6-goomph", "stage6-karaf"):
        read_diffs(name)                                                          # §2
    switch = next(c for c in cmds if "stage6_switch.py" in c)                     # §3: the records the script writes
    assert '--at "$CUTOFF"' in switch and any(c.startswith("CUTOFF=$(TZ=Asia/Singapore date ") for c in cmds)
    env["CUTOFF"], at = "20261123T184500", "2026-11-23T18:45:00+08:00"            # D-074: the time §3 runs
    qualifies = {CVE: True, SECOND: goomph_qualifies, BACKUP: True}
    for cve, ok in qualifies.items():
        record = Path(Template(f"$D/switch/{cve}-$CUTOFF.json").substitute(env))
        record.parent.mkdir(parents=True, exist_ok=True)
        record.write_text(json.dumps({"cve": cve, "at": at, "observed": at,
                                      "decision": st.QUALIFIES if ok else "does not qualify"}))
    names = {"stage6-mpxj": CVE, "stage6-goomph": SECOND, "stage6-karaf": BACKUP}
    exported = [n for n, cve in names.items() if qualifies[cve]]
    for c in [c for c in cmds if "lwt.stage6_target freeze-check" in c]:          # §5: the qualifying schedules
        if (argv := _runner_argv(c, env))[argv.index("--name") + 1] in exported:
            assert st.main(argv) == 0
    assert st.main(runner("lwt.stage6_target assemble")) == 0
    out = Path(env["OUT"])
    assembly = json.loads((out / "assembly.json").read_text())
    assert [e["schedule"] for e in assembly["exported"]] == exported
    assert [s["schedule"] for s in assembly["audit"]["superseded"]] == ([] if goomph_qualifies else ["stage6-goomph"])
    assert [(c["schedule"], c["draw"]) for c in assembly["cut"]] == ([] if goomph_qualifies else [("stage6-karaf", 2)])
    assert (assembly["cutoff"], assembly["cutoff_decision"]) == (at, "D-074")    # amendment 4
    calls = _fake_predict(monkeypatch)
    monkeypatch.setattr(ch, "spec_for", lambda cve, root: object())
    scorer_spec_for = stage6_scoring.spec_for                 # the stand-ins' own specs (SUBJECTS), for the report
    monkeypatch.setattr(stage6_scoring, "spec_for", lambda cve, root: (_ for _ in ()).throw(FileNotFoundError(cve)))
    scoring = next(c for c in cmds if "lwt.stage6_target predict" in c)
    with pytest.raises(SystemExit, match="final disposition has not run"):       # not before §7
        st.main(_runner_argv(scoring, env))
    prepared = [names[n] for n in exported if names[n] != CVE]   # label sets prepared; each builder dropped T06
    for cve in prepared:
        for s in (cve, f"{cve}.twins"):
            (world.paths.data / "data" / "challenges").mkdir(parents=True, exist_ok=True)
            (world.paths.data / "data" / "challenges" / f"{s}.public.jsonl").write_text("")
    monkeypatch.setattr(sl, "_capture", lambda cmd: subprocess.CompletedProcess(cmd, 0, json.dumps({
        "cve": cmd[cmd.index("--cve") + 1], "run_id": "b-1", "spec_sha256": "spec-1", "drops": [{
            "family": "T06", "bases": ["vulnerable", "fixed"], "reason": "no block", "verified": None}]}), ""))
    registry.mkdir(parents=True)                  # the builder's --drops --json, for its installed spec
    section7 = [c for c in cmds if "lwt.stage6_labels" in c and " run " not in c]   # §7 (after §6)
    assert "--final" in section7[-1]
    for c in section7[:-1]:
        assert labels(c) == 0
    with pytest.raises(SystemExit, match=r"no decision on the standing drop of \['T06'\]"):
        labels(section7[-1])                      # the final disposition waits for the operator's drop decisions
    for cve in prepared:
        (registry / f"{cve}.drops.csv").write_text("family,decision,reason,spec_sha256\n"
                                                   "T06,reject-drop,the target has a block,spec-1\n")
    assert labels(section7[-1]) == 0
    final = json.loads((world.paths.data / "data" / "stage6" / "labels" / "final.json").read_text())
    assert final["item3_undecided"] == {cve: ["T06"] for cve in prepared}
    assert st.main(_runner_argv(scoring, env)) == 0                               # §8
    predicted = json.loads((out / "predict.json").read_text())                   # the final label record, in the bundle
    assert json.loads((out / "labels_final.json").read_text()) == final
    assert predicted["labels_final"]["sha256"] == file_sha256(out / "labels_final.json")
    (world.paths.data / "data" / "stage6" / "labels" / "final.json").unlink()    # the report reads the bundle's copy
    report = __import__("shlex").split(scoring.split("&&")[1])
    report = [Template(w).safe_substitute(env) for w in report[report.index("lwt.stage6_scoring") + 1:]]
    with pytest.raises(SystemExit, match=f"{prepared[-1]} .*no spec.*the evaluator registry that scored it"):
        stage6_scoring.main(report)               # review S6-005: the draws predict evaluated need their specs
    assert not (out / "report.md").exists() and not (out / "decisions.json").exists()
    monkeypatch.setattr(stage6_scoring, "spec_for", scorer_spec_for)
    assert stage6_scoring.main(report) == 0
    assert list(predicted["unavailable"]) == [CVE] and {c[c.index("--cve") + 1] for c in calls} == set(prepared)
    assert predicted["unavailable"][CVE].startswith("label chain: spec unavailable")
    decided = json.loads((out / "decisions.json").read_text())
    assert [d["target"] for d in decided] == [names[n] for n in exported]
    assert [d["item3_undecided"] for d in decided[1:]] == [{"T06": "the target has a block"}] * len(prepared)


def test_the_builtin_arm_reads_a_cwe_number_written_without_leading_zeros():
    # upstream's project_info.csv writes CVE-2025-46096's CWE as "CWE-22" (D-075)
    assert st.builtin_slot("CWE-22") == st.builtin_slot("CWE-022")
    assert "node instanceof PathInjectionSanitizer" in st.builtin_slot("CWE-22")
    with pytest.raises(KeyError):
        st.builtin_slot("CWE-079")
