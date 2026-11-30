"""The fresh test's host and factoring drivers (D-085): scripts/replicate.py's new options and scripts/fresh_host.py."""

from __future__ import annotations

import hashlib
import json
import shutil
import sys
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace

import pytest

from lwt import memory
from lwt.config import REPO_ROOT, LwtPaths
from lwt.provenance import file_sha256

sys.path.insert(0, str(REPO_ROOT / "scripts"))


def test_the_replication_runner_keeps_the_replications_stage_and_rows_by_default(monkeypatch, tmp_path):
    import replicate
    assert (replicate.STAGE, replicate.OUT) == ("replication", REPO_ROOT / "reports/replication/qlcoder_runs.jsonl")
    seen = {}
    monkeypatch.setattr(replicate, "worker", lambda jobs: seen.setdefault("jobs", list(jobs)))
    monkeypatch.setattr(replicate, "done", lambda: set())
    monkeypatch.setattr(sys, "argv", ["replicate.py", "--models", "claude-code:m", "--claude", "1", "--codex", "0",
                                      "--stage", "fresh-v2-target", "--out", str(tmp_path / "new" / "rows.jsonl"),
                                      "CVE-1"])
    try:
        replicate.main()
        assert (replicate.STAGE, replicate.OUT) == ("fresh-v2-target", tmp_path / "new" / "rows.jsonl")
        assert replicate.OUT.parent.is_dir()   # created on a first launch, so the rows are recorded
        assert seen["jobs"] == [("claude-code", "m", "CVE-1")]
    finally:
        replicate.STAGE, replicate.OUT = "replication", REPO_ROOT / "reports/replication/qlcoder_runs.jsonl"


def test_a_cve_has_one_host_and_is_not_factored_before_it(tmp_path):
    import fresh_host
    paths = LwtPaths(repo=REPO_ROOT, data=tmp_path)
    rows = fresh_host.folder(paths) / "qlcoder_runs.jsonl"
    rows.parent.mkdir(parents=True)
    with pytest.raises(SystemExit, match="no host run yet"):
        fresh_host.factor(paths, "CVE-1")
    row = {"run_id": "q-CVE-1", "cve": "CVE-1", "model": fresh_host.MODEL, "accepted": True}
    rows.write_text(json.dumps(row) + "\n" + json.dumps({**row, "model": "other"}) + "\n")
    assert fresh_host.host(paths, "CVE-1") == row and fresh_host.host(paths, "CVE-2") is None
    assert fresh_host.summary(paths, "CVE-1")["host"] == "q-CVE-1"
    rows.write_text(rows.read_text() + json.dumps({**row, "run_id": "q-CVE-1b"}) + "\n")
    with pytest.raises(SystemExit, match="2 host runs"):
        fresh_host.host(paths, "CVE-1")


def test_a_variant_is_built_with_its_bases_reference_recipe(tmp_path):
    """D-085's QTIWorks: its subject is prepared with --unresolved-ok (D-056), so its variants are too; a subject
    prepared with the default recipe keeps it."""
    from prepare_challenges import RECIPE, reference_recipe
    for base, recipe in (("vulnerable", RECIPE), ("fixed", {**RECIPE, "unresolved_ok": True})):
        (tmp_path / base / "db").mkdir(parents=True)
        (tmp_path / base / "LWT_DB.json").write_text(json.dumps({"spec": {"build_recipe": recipe}}))
    manifest = {f"{b}_db": str(tmp_path / b / "db") for b in ("vulnerable", "fixed")}
    assert reference_recipe(manifest, "vulnerable") == RECIPE
    assert reference_recipe(manifest, "fixed") == {**RECIPE, "unresolved_ok": True}


# -- D-085's settings, one draw per fit, through Stage 6's steps (scripts/fresh_host.py draws and bundle) ------------

from test_stage6_target import CVE, QUERY, _frozen, _library_fit, _pack, world  # noqa: E402,F401 (the fakes' world)

_OPENED: list[str] | None = None            # every file opened while set (sys.addaudithook's "open" events)
LABEL_READS = ("private_evaluation", "/data/challenges", "labels.csv", "labels.candidates.csv", "/specs/")


def _audit(event, args):
    if _OPENED is not None and event == "open" and isinstance(args[0], (str, __import__("os").PathLike)):
        _OPENED.append(__import__("os").fspath(args[0]))


def _opened(call):
    """CALL's result and every file it opened (an audit hook, installed once for the session)."""
    global _OPENED
    if not getattr(sys, "_lwt_fresh_audit", False):
        sys.addaudithook(_audit)
        sys._lwt_fresh_audit = True
    _OPENED = []
    try:
        return call(), list(_OPENED)
    finally:
        _OPENED = None


@pytest.fixture
def fresh(world, monkeypatch):
    """The stage6_target test world with the library's two frozen fits of batch main and CVE's one host: its QLCoder
    run, then `fresh_host.factor` (the world's fake factoring); Stage 6's lanes run in this process."""
    import fresh_host
    from lwt import stage6_target as st
    paths = world.paths
    fits = [_library_fit(paths, k) for k in (1, 2)]
    run_id = f"q-{CVE}-claude-sonnet-5-5-20261124-173920"
    q = _pack(paths.runs / run_id / "results", query=QUERY)
    frozen = _frozen(q, paths.runs / run_id / "frozen" / "iter-1")
    st._write(paths.runs / run_id / "run_summary.json", {
        "run_id": run_id, "cve": CVE, "accepted": True, "final_query": str(q), "final_frozen": frozen,
        "accepted_iteration": 1, "error_kind": None, "iterations": [{"iteration": 1, "query_path": str(q),
                                                                     "compiled": True, "frozen": frozen}]})
    memory.append_jsonl(fresh_host.folder(paths) / "qlcoder_runs.jsonl",
                        {"run_id": run_id, "cve": CVE, "model": fresh_host.MODEL, "accepted": True})
    monkeypatch.setattr(st, "STAGE_FACTOR", st.STAGE_FACTOR)        # `factor` sets the fresh test's ledger stage
    fresh_host.factor(paths, CVE)
    lanes, real = [], fresh_host.lanes

    def in_process(paths, name, cves):                              # Stage 6's lanes, without their processes
        lanes.append(list(cves))
        return {"lanes": {c: [m["draw"] for m in st.lane(paths, name, c)] for c in cves}}
    monkeypatch.setattr(fresh_host, "lanes", in_process)
    world.fresh = SimpleNamespace(module=fresh_host, st=st, fits=fits, host=fresh_host.folder(paths) / CVE,
                                  run_id=run_id, lanes=lanes, real_lanes=real)
    return world


def _run(w, **kw):
    return w.fresh.module.draws(w.paths, name="fresh", cves=[CVE], dispositions={CVE: ("accepted", "test")}, **kw)


def _draws(w):
    return w.fresh.st.draws(w.paths, "fresh")


def test_both_draws_share_the_hosts_synthesis_and_factoring_and_each_offer_uses_its_own_fit(fresh):
    w, f = fresh, fresh.fresh
    _run(w)
    d1, d2 = _draws(w)
    host = {s: json.loads((f.host / f"{s}.json").read_text()) for s in ("synthesis", "factoring")}
    for d in (d1, d2):
        assert {s: json.loads((d.dir / f"{s}.json").read_text()) for s in host} == host     # copied, both draws
    m1, m2 = (json.loads((d.dir / "manifest.json").read_text()) for d in (d1, d2))
    assert m1["record"]["arms"]["original"] == m2["record"]["arms"]["original"] == host["synthesis"]["query"]
    assert m1["records"]["factoring"]["host"] == m2["records"]["factoring"]["host"] == host["factoring"]["host"]
    assert len(w.fake.factored) == 1                     # the host's one factoring, never a draw's
    for d, fit in zip((d1, d2), f.fits):                 # draw k offers from fit k
        o = json.loads((d.dir / "offer.json").read_text())
        assert o["fit"]["path"] == str(fit.resolve()) and o["offered"]["code"].startswith(str(fit))
    s = json.loads((f.st.root(w.paths, "fresh") / "schedule.json").read_text())
    assert (s["targets"], s["fits"], s["batch"], s["controls"], s["seeds"]) == (
        [CVE], [str(x.resolve()) for x in f.fits], "main", False, {})
    assert {k: x["selected"] for k, x in m1["record"]["ladders"].items()} == {   # every candidate passes here (D-088)
        "v2": "scoped_union", "v2_top1": "scoped_union_top1", "gated_builtin": "builtin"}


def test_no_control_runs_and_the_operators_disposition_is_carried_as_read_diff_records_it(fresh):
    w, f = fresh, fresh.fresh
    _run(w)
    assert w.fake.scratch == [] and w.fake.cmds == []      # no scratch builder, no QLCoder run or continuation
    for d in _draws(w):
        for c in f.st.CONTROLS:
            rec = json.loads((d.dir / "controls" / f"{c}.json").read_text())
            assert rec["status"] == "not_run" and "D-085" in rec["why"]
        m = json.loads((d.dir / "manifest.json").read_text())
        assert {c: m["record"]["arm_status"][c] for c in f.st.CONTROLS} == dict.fromkeys(f.st.CONTROLS, "not_run")
        assert m["run_status"] == "complete" and m["status"] == "scored"
        read = json.loads((d.dir / "factoring.read.json").read_text())
        diff = json.loads((f.host / "factoring.json").read_text())["diff"]
        assert (read["disposition"], read["hash"], read["diff"], read["why"]) == ("accepted", diff["hash"],
                                                                               diff["path"], "test")


def test_records_are_written_once_and_a_restart_resumes(fresh, monkeypatch):
    w, f = fresh, fresh.fresh
    calls = {"tests": 0}
    real = f.st.run_pair_tests

    def interrupted(paths, cve, run_id, queries, out):          # draw 1's ladders stop the first time
        calls["tests"] += 1
        if calls["tests"] == 1:
            raise SystemExit("stopped")
        return real(paths, cve, run_id, queries, out)
    monkeypatch.setattr(f.st, "run_pair_tests", interrupted)
    with pytest.raises(SystemExit, match="stopped"):
        _run(w)
    d1, d2 = _draws(w)
    assert (d1.dir / "arms.json").exists() and not (d1.dir / "ladders.json").exists() and not d2.dir.joinpath(
        "offer.json").exists()
    before = {p: p.read_bytes() for d in (d1, d2) for p in d.dir.rglob("*.json")}
    offers = len([s for s in w.fake.seen if s[0] == "operation"])
    _run(w)                                                      # resumes: draw 1's ladders, then draw 2
    assert len([s for s in w.fake.seen if s[0] == "operation"]) == offers + 1      # draw 2's offer only
    assert all(p.read_bytes() == b for p, b in before.items())                      # nothing written twice
    done = {p: p.read_bytes() for d in (d1, d2) for p in d.dir.rglob("*.json")}
    tested, compiled = calls["tests"], len(w.fake.compiled)
    out = _run(w)                                                # complete: nothing runs again
    assert out["lanes"] == {CVE: [1, 2]} and calls["tests"] == tested and len(w.fake.compiled) == compiled
    assert {p: p.read_bytes() for d in (d1, d2) for p in d.dir.rglob("*.json")} == done


def test_a_changed_host_or_another_schedule_is_refused(fresh, tmp_path):
    w, f = fresh, fresh.fresh
    _run(w)
    with pytest.raises(SystemExit, match="schedules"):           # the schedule is fixed once written
        f.module.draws(w.paths, name="fresh", cves=[CVE, "CVE-2022-4583"], dispositions={CVE: ("accepted", "test")})
    host = json.loads((f.host / "factoring.json").read_text())["host"]
    Path(host["query"]).write_text("changed")                    # the factored host changed after it was recorded
    with pytest.raises(SystemExit, match="changed"):
        _run(w)


def test_the_export_has_the_scorers_format_and_predict_waits_for_final_labels(fresh, tmp_path):
    w, f = fresh, fresh.fresh
    _run(w)
    out = tmp_path / "export"
    record = f.module.bundle(w.paths, out, name="fresh")
    rows = [json.loads(x) for x in (out / "draws.jsonl").read_text().splitlines()]
    assert [(r["cve"], r["draw"], r["status"]) for r in rows] == [(CVE, 1, "scored"), (CVE, 2, "scored")]
    assert rows[0]["arms"]["original"] == rows[1]["arms"]["original"]                # one host (D-087, reading 9)
    assert json.loads((out / "targets.json").read_text()) == [{"target": CVE, "cve": CVE}]
    assert record["exported"] == [{"schedule": "fresh", "target": CVE, "freeze_sha256": file_sha256(
        f.st.root(w.paths, "fresh") / "freeze.json")}] and record["switch"] == [] and record["cut"] == []
    assert record["bundle"] == {x: file_sha256(out / x) for x in ("draws.jsonl", "targets.json")}
    from lwt.fresh_criterion import _same_host                                         # the criterion's own check
    fits = {f"fit{r['draw']}": SimpleNamespace(query=r["arms"]["original"]) for r in rows}
    assert _same_host(CVE, fits)["how"] == "one query path in both fits"
    with pytest.raises(SystemExit, match="published once"):
        f.module.bundle(w.paths, out, name="fresh")
    with pytest.raises(SystemExit, match="label chain has not finished"):              # final labels first
        f.st.predict(w.paths, out)
    assert not (out / "predictions.jsonl").exists() and not (out / "labels_final.json").exists()


def test_no_step_reads_a_label_file(fresh, tmp_path):
    w, f = fresh, fresh.fresh
    decoy = tmp_path / "private_evaluation" / "CVE-0000-0000.labels.csv"      # the detector sees a label read
    decoy.parent.mkdir()
    decoy.write_text("challenge_id,label\n")
    _, seen = _opened(decoy.read_text)
    assert [p for p in seen if any(x in p for x in LABEL_READS)] == [str(decoy)]
    _, opened = _opened(lambda: (_run(w), f.module.bundle(w.paths, tmp_path / "export", name="fresh")))
    assert opened and not [p for p in opened if any(x in p for x in LABEL_READS)]


def test_the_fresh_schedules_lanes_are_stage6s_one_per_cve(fresh, monkeypatch):
    w, f = fresh, fresh.fresh
    _run(w)
    started = []

    class Popen:
        def __init__(self, cmd, **kw):
            started.append((cmd, kw["env"]["LWT_DATA_ROOT"]))

        def wait(self):
            return 0
    monkeypatch.setattr(f.module.subprocess, "Popen", Popen)
    out = f.real_lanes(w.paths, "fresh", [CVE])                  # the driver's own: Stage 6's lane per CVE
    assert started == [([sys.executable, "-m", "lwt.stage6_target", "lane", "--name", "fresh", "--target", CVE],
                        str(w.paths.data))]
    assert out["lanes"] == {CVE: 0} and set(out["draws"]) == {f"{CVE} draw 1", f"{CVE} draw 2"}
    assert {x["status"] for x in out["draws"].values()} == {"scored"}


def test_the_fresh_schedule_is_d085s_queue_on_the_librarys_fits():
    import fresh_host
    from lwt.fresh_criterion import QUEUE, RESERVES
    assert fresh_host.QUEUE == QUEUE == ("CVE-2022-4583", "CVE-2022-21675", "CVE-2022-39367")
    for cve in QUEUE:                                         # FD-009: each primary reading, by key (24 Nov 18:25)
        assert fresh_host.DIFF_DISPOSITIONS[cve] == ("accepted", fresh_host.DISPOSITION_SOURCE)
    assert "D-085" in fresh_host.DISPOSITION_SOURCE and "18:25" in fresh_host.DISPOSITION_SOURCE
    for cve in RESERVES[:2]:                                  # and the prepared reserves' readings, apart (25 Nov)
        assert fresh_host.DIFF_DISPOSITIONS[cve] == ("accepted", fresh_host.RESERVE_DISPOSITION_SOURCE)
    assert "D-085's amendment of 25 Nov" in fresh_host.RESERVE_DISPOSITION_SOURCE
    assert RESERVES[2] not in fresh_host.DIFF_DISPOSITIONS   # SW360 is not prepared
    assert fresh_host.BATCH == "main"
    assert fresh_host.SCHEDULES == {"fresh-v2": QUEUE, "fresh-v2-reserve-1": ("CVE-2025-14311",),
                                    "fresh-v2-reserve-2": ("CVE-2026-23907",)}
    with pytest.raises(SystemExit, match="registered"):
        fresh_host.main(["draws", "--cve", "CVE-2022-4583"])
    with pytest.raises(SystemExit, match="registered"):
        fresh_host.main(["draws", "--name", "fresh-v2-reserve-1", "--cve", "CVE-2025-14311"])


# -- review code-20261124-freshdriver (gpt-6.2-astra): FD-001, FD-002, FD-003, FD-005, FD-006 -------------------------

def _documented(prefix: str) -> str:
    """The docstring's command that starts with PREFIX, without its trailing comment."""
    import fresh_host
    return next(x.strip().split(" #")[0].rstrip() for x in fresh_host.__doc__.splitlines()
                if x.strip().startswith(prefix))


def test_the_export_needs_the_registered_readings_both_draws_and_no_cut(fresh, tmp_path, monkeypatch):
    """FD-001: a reading that Stage 6's read-diff recorded against the registered disposition, a draw without a
    complete manifest, a draw that Stage 6's cut removed, or a fresh schedule without D-085's dispositions refuses the
    export, before anything is written."""
    w, f = fresh, fresh.fresh
    _run(w)
    f.st.read_diff(w.paths, "fresh", CVE, 1, "rejected", "a later reading")           # Stage 6's own writer
    with pytest.raises(SystemExit, match="not the registered disposition"):
        f.module.bundle(w.paths, tmp_path / "export", name="fresh")
    assert not (tmp_path / "export").exists() and not (f.st.root(w.paths, "fresh") / "freeze.json").exists()
    f.st.read_diff(w.paths, "fresh", CVE, 1, "accepted", "test")                      # the registered one again
    assert f.module.export_problems(w.paths, "fresh") == []
    (f.st.draws(w.paths, "fresh")[1].dir / "manifest.json").unlink()                 # draw 2 unfinished
    assert f.module.export_problems(w.paths, "fresh") == [f"{CVE} draw 2: no complete manifest"]

    in_process = f.module.lanes

    def cut_first(paths, name, cves):                                               # Stage 6's cut, before draw 2
        f.st.cut(paths, name, 2, "a Stage 6 cut")
        return in_process(paths, name, cves)
    monkeypatch.setattr(f.module, "lanes", cut_first)
    f.module.draws(w.paths, name="cut", cves=[CVE], dispositions={CVE: ("accepted", "test")})
    assert f.module.export_problems(w.paths, "cut") == ["draw 2 is cut: D-085 scores both fits",
                                                       f"{CVE} draw 2: no complete manifest"]
    with pytest.raises(SystemExit, match="draw 2 is cut"):
        f.module.bundle(w.paths, tmp_path / "export", name="cut")
    monkeypatch.setattr(f.module, "lanes", in_process)
    f.module.draws(w.paths, name=f.module.NAME, cves=[CVE], dispositions={CVE: ("accepted", "test")})
    assert f.module.export_problems(w.paths, f.module.NAME) == [f"{f.module.NAME} registered the dispositions "
                                                                f"{{'{CVE}': ['accepted', 'test']}}, not the "
                                                                "operator's (DIFF_DISPOSITIONS)"]


def test_an_interrupted_export_leaves_nothing_to_score(fresh, tmp_path, monkeypatch):
    """FD-002: the export is written aside and appears at OUT only complete, by one rename: while Stage 6's records
    are written nothing is at OUT for predict, and an interrupted export leaves nothing at or beside OUT."""
    w, f = fresh, fresh.fresh
    _run(w)
    out, real = tmp_path / "exports" / "export", f.st.write_bundle
    seen = []

    def observe(where, rows, targets):                                             # Stage 6's bundle writer
        real(where, rows, targets)
        assert (where / "draws.jsonl").is_file() and where != out and not out.exists()
        with pytest.raises(FileNotFoundError):                                     # nothing for predict to score
            f.st.predict(w.paths, out)
        seen.append(where)
    with monkeypatch.context() as m:
        m.setattr(f.st, "write_bundle", observe)
        m.setattr(f.module, "code_state", lambda root: (_ for _ in ()).throw(RuntimeError("interrupted")))
        with pytest.raises(RuntimeError, match="interrupted"):
            f.module.bundle(w.paths, out, name="fresh")
    assert seen and not out.exists() and list(out.parent.iterdir()) == []         # nothing at or beside OUT
    record = f.module.bundle(w.paths, out, name="fresh")                             # completed: published whole
    assert (out / "assembly.json").is_file() and record["bundle"]["draws.jsonl"] == file_sha256(out / "draws.jsonl")
    assert [p.name for p in out.parent.iterdir()] == ["export"]
    saved = json.loads((out / "assembly.json").read_text())                      # D-091 moved the labels' cutoff
    assert saved["cutoff"] == "2026-11-25T22:00:00+08:00" and saved["cutoff_decision"].startswith("D-091 ")


def test_a_query_changed_after_the_export_stops_the_documented_predict(fresh, tmp_path, monkeypatch, capsys):
    """FD-003 (with FD-004): the documented sequence runs Stage 6's freeze check of each schedule the export draws from
    right before predict, joined by &&, and the check fails once a query the export names has changed."""
    w, f = fresh, fresh.fresh
    _run(w)
    out = tmp_path / "export"
    f.module.bundle(w.paths, out, name="fresh")
    monkeypatch.setattr(LwtPaths, "from_env", classmethod(lambda cls: w.paths))
    assert f.module.main(["freeze-check", "--bundle", str(out)]) == 0
    assert json.loads(capsys.readouterr().out)["schedules"] == ["fresh"]
    Path(json.loads((f.host / "synthesis.json").read_text())["query"]).write_text("select 42\n")   # QLCoder's query
    assert f.module.main(["freeze-check", "--bundle", str(out)]) == 1
    assert json.loads(capsys.readouterr().out)["problems"]["fresh"]
    check, predict = (x.strip() for x in _documented(  # one command, continued over two lines in the source
        "python scripts/fresh_host.py freeze-check --bundle").split("&&"))
    assert check == 'python scripts/fresh_host.py freeze-check --bundle "$F/export" >> "$F/predict.log" 2>&1'
    assert predict == 'setsid --wait python -m lwt.stage6_target predict --bundle "$F/export" >> "$F/predict.log" 2>&1'


def test_the_documented_sequence_logs_each_step_and_takes_both_exports_through_the_same_steps():
    """D-089 and D-090: after the cutoff every documented command logs under $F; the criterion's export and the
    supplementary one come from the same dispositions file, and each goes through the freeze check and predict, the
    scorer and standard CodeQL, whose folder lies beside the export; the criterion runs twice on the criterion's export
    alone, the primary reading (`--empty-slot installed`) first and D-087's reading 5 (`--empty-slot factoring`)
    beside it, each into a folder of its own, from the dispositions and never with two hosts per CVE; the cost report
    runs once."""
    import shlex
    import fresh_host
    lines = [" ".join(x.split()) for x in fresh_host.__doc__.splitlines()]
    start = lines.index("# after the label cutoff, Wed 25 Nov 22:00 SGT (D-091; D-085 had Fri 27 Nov 18:00 SGT):")
    after = lines[start:next(i for i, x in enumerate(lines) if i > start and x.startswith("The criterion's two runs"))]
    runs = [shlex.split(x.split(" #")[0]) for x in after if x.startswith(("python ", "setsid ", '[ -e "$B" ] && '))]
    assert runs and all(any(t.startswith("$F/") and t.endswith(".log") for t in r) for r in runs)

    def value(r, option):
        return r[r.index(option) + 1]

    def what(r):                                        # the command the line's first python runs
        return " ".join(r[r.index("python") + 1:r.index("python") + 3])
    bundles = [(value(r, "--out"), value(r, "--dispositions"), "--supplementary" in r) for r in runs
               if what(r) == "scripts/fresh_host.py bundle"]
    assert bundles == [("$F/export", "$F/dispositions.json", False),
                       ("$F/export-supplementary", "$F/dispositions.json", True)]
    exports = [b[0] for b in bundles]
    checks = [r for r in runs if what(r) == "scripts/fresh_host.py freeze-check"]
    assert [{r[i + 1] for i, t in enumerate(r) if t == "--bundle"} for r in checks] == [{e} for e in exports]
    assert all(r.index("freeze-check") < r.index("&&") < r.index("predict") for r in checks)
    assert [r[r.index("report") + 1] for r in runs if what(r) == "-m lwt.stage6_scoring"
            and "report" in r] == [f"{e}/draws.jsonl" for e in exports]
    assert [(value(r, "--bundle"), value(r, "--out")) for r in runs if "standard" in r] == [
        ("$F/export", "$F/standard"), ("$F/export-supplementary", "$F/standard-supplementary")]
    criteria = [r for r in runs if what(r) == "-m lwt.fresh_criterion"]
    assert [(r[r.index("lwt.fresh_criterion") + 1], value(r, "--dispositions"), value(r, "--empty-slot"),
             value(r, "--out")) for r in criteria] == [
        ("$F/export/draws.jsonl", "$F/dispositions.json", "installed", "$F/criterion-installed"),
        ("$F/export/draws.jsonl", "$F/dispositions.json", "factoring", "$F/criterion-factoring")]
    assert not any("--two-hosts" in r for r in criteria)
    assert [value(r, "--out") for r in runs if what(r) == "scripts/fresh_host.py cost"] == ["$F/cost"]


def test_the_shared_final_record_is_backed_up_once_and_required_before_the_final_disposition(tmp_path):
    """FD-005: the documented backup keeps the shared final record as the fresh test found it, through a restart, and
    the final disposition runs only once the backup exists."""
    import os
    import subprocess
    d = tmp_path / "stage6"
    (d / "labels").mkdir(parents=True)
    env = {**os.environ, "D": str(d), "F": str(tmp_path)}                         # F: the steps' logs
    name, copy = _documented('B="$D/labels/final.before-fresh.json"'), _documented('[ -e "$B" ] || cp -p')
    final = _documented('[ -e "$B" ] && python -m lwt.stage6_labels disposition $C --final')
    (d / "labels" / "final.json").write_text("the previous study's")
    subprocess.run(["sh", "-c", f"{name}\n{copy}"], env=env, check=True)
    (d / "labels" / "final.json").write_text("the fresh test's")                    # finalized, then a restart
    subprocess.run(["sh", "-c", f"{name}\n{copy}"], env=env, check=True)
    assert (d / "labels" / "final.before-fresh.json").read_text() == "the previous study's"
    stub = tmp_path / "bin" / "python"                                              # stands in for the disposition
    stub.parent.mkdir()
    stub.write_text('#!/bin/sh\necho ran >> "$D/ran"\n')
    stub.chmod(0o755)
    env["PATH"] = f"{stub.parent}{os.pathsep}{os.environ['PATH']}"
    assert subprocess.run(["sh", "-c", f"{name}\n{final}"], env=env).returncode == 0
    (d / "labels" / "final.before-fresh.json").unlink()
    assert subprocess.run(["sh", "-c", f"{name}\n{final}"], env=env).returncode != 0
    assert (d / "ran").read_text() == "ran\n"                                      # only with the backup


def test_a_failed_lane_fails_the_draws_command_and_keeps_its_record(fresh, monkeypatch, capsys):
    """FD-006: `draws` prints every lane's exit code and each draw's state, and exits 1 when a lane failed."""
    w, f = fresh, fresh.fresh

    class Exited:
        def wait(self):
            return 7

    def lanes(paths, name, cves):
        with monkeypatch.context() as m:
            m.setattr(f.module.subprocess, "Popen", lambda *a, **kw: Exited())
            return f.real_lanes(paths, name, cves)
    monkeypatch.setattr(f.module, "lanes", lanes)
    monkeypatch.setattr(f.module, "stop_on_signals", lambda: None)
    monkeypatch.setattr(LwtPaths, "from_env", classmethod(lambda cls: w.paths))
    code = f.module.main(["draws", "--name", "dev-rc", "--cve", CVE, "--disposition", f"{CVE}=accepted"])
    out = json.loads(capsys.readouterr().out)
    assert code == 1 and out["lanes"] == {CVE: 7} and set(out["draws"].values()) == {"no manifest"}


# -- review FD-004: the cohort D-087's reserve rule admits, exported from the queue's and the reserves' schedules ------

def test_the_reserve_rule_admits_the_queued_cves_that_hold_places_then_reserves_in_order():
    import fresh_host
    q, r = ("A", "B", "C"), ("R1", "R2")
    admit = lambda d: fresh_host.admitted(d, q, r)                                      # noqa: E731
    assert admit({"A": "scored", "B": "no verified pair", "C": "scored", "R1": "scored"}) == ["A", "C", "R1"]
    assert admit({"A": "scored", "B": "scored", "C": "scored"}) == ["A", "B", "C"]                # no reserve reached
    assert admit({"A": "scored", "B": "label failure", "C": "a method-dependent end",            # holds its place
                  "R1": "label failure", "R2": "scored"}) == ["A", "C", "R2"]
    with pytest.raises(SystemExit, match="R1 has no disposition"):
        admit({"A": "scored", "B": "ineligible", "C": "scored"})


Q = (CVE, "CVE-SYNTHETIC-Q2", "CVE-SYNTHETIC-Q3")              # a queue, and three reserves of which two are prepared
R = ("CVE-SYNTHETIC-R1", "CVE-SYNTHETIC-R2", "CVE-SYNTHETIC-R3")
SCORED, NO_PAIR, FAILED = "scored", "no verified pair", "label failure"


@pytest.fixture
def sequence(fresh, monkeypatch, tmp_path, capsys):
    """The documented sequence on stand-ins, as the driver review's probes ran it: three queued CVEs (CVE has its host
    already), three reserves with a schedule each for the first two (registered as fresh_host registers the real
    ones), an evaluator registry of its own, the label chain's commands, CodeQL and the evaluator's cohort faked, and
    predictions in which the method repairs one pair on every CVE. Its steps run through the commands' own `main`."""
    import subprocess
    from lwt import challenges, codeql_runner, fresh_criterion, memory_run
    from lwt import stage6_labels as labels, stage6_scoring as scoring
    from test_fresh_criterion import ALL, CASES, CHECKS, OP, REPAIRING, VARIANTS
    from test_stage6_target import SOURCE, _subject
    f = fresh.fresh
    paths = LwtPaths(tmp_path / "isolated-evaluator", fresh.paths.data)
    monkeypatch.setattr(LwtPaths, "from_env", classmethod(lambda cls: paths))
    monkeypatch.setattr(memory_run, "load_split", lambda: {c: {} for c in (*Q, *R, SOURCE)})
    monkeypatch.setattr(f.module, "QUEUE", Q)
    monkeypatch.setattr(f.module, "RESERVES", R)
    monkeypatch.setattr(f.module, "SCHEDULES", {"fresh-v2": Q, "fresh-v2-reserve-1": (R[0],),
                                                "fresh-v2-reserve-2": (R[1],)})
    monkeypatch.setattr(f.module, "DIFF_DISPOSITIONS", dict.fromkeys((*Q, *R[:2]), ("accepted", "in this test")))
    monkeypatch.setattr(f.module, "stop_on_signals", lambda: None)
    def lanes(paths, name, cves):                                               # Stage 6's lanes, in this process
        for c in cves:
            f.st.lane(paths, name, c)
        return {"lanes": dict.fromkeys(cves, 0)}
    monkeypatch.setattr(f.module, "lanes", lanes)
    monkeypatch.setattr(labels, "prepared", lambda paths, cve: [cve])
    monkeypatch.setattr(labels, "_call", lambda cmd: 0)
    monkeypatch.setattr(labels, "_capture", lambda cmd: subprocess.CompletedProcess(cmd, 0, json.dumps({
        "run_id": "test", "spec_sha256": "test", "drops": []}), ""))
    spec = SimpleNamespace(operation=challenges.Operation(*OP), operation_call=None)
    monkeypatch.setattr(challenges, "spec_for", lambda cve, registry: spec)
    monkeypatch.setattr(codeql_runner, "CodeQLRunner", lambda *a, **kw: None)
    s = SimpleNamespace(paths=paths, f=f, out=tmp_path / "export", ends=tmp_path / "dispositions.json",
                        supplementary=tmp_path / "export-supplementary", predicted=[], pairless=set())

    def measure(runner, paths, cve, arms, *, draw, target, **kw):                 # the method repairs one pair
        s.predicted.append((cve, draw))
        return [{"target": target, "cve": cve, "draw": draw, "arm": arm, "case": case, "query": q,
                 "method": REPAIRING.get(arm, ALL)[case], "operation": REPAIRING.get(arm, ALL)[case],
                 "operation_anchor": OP, "operation_lines": [14, 14]} for arm, q in arms.items() for case in CASES]
    monkeypatch.setattr(scoring, "predict_records", measure)
    monkeypatch.setattr(scoring, "load_cohort", lambda paths, cve, statuses, unavailable: {
        "spec": (unavailable or {}).get(cve) or spec, "loaded": (VARIANTS, [] if cve in s.pairless else CHECKS),
        "databases": {}, "writes": {v.case_id: dict.fromkeys(scoring.AUDITORS, (OP[0], 14, v.program))
                                    for v in VARIANTS}})

    def hosts(*cves):                                                           # each CVE's one host and factoring
        for cve in cves:
            _subject(paths, cve)
            run = f"q-{cve}"
            q = _pack(paths.runs / run / "results", query=QUERY)
            frozen = _frozen(q, paths.runs / run / "frozen" / "iter-1")
            f.st._write(paths.runs / run / "run_summary.json", {
                "run_id": run, "cve": cve, "accepted": True, "final_query": str(q), "final_frozen": frozen,
                "accepted_iteration": 1, "iterations": [{"iteration": 1, "compiled": True, "frozen": frozen}]})
            memory.append_jsonl(f.module.folder(paths) / "qlcoder_runs.jsonl",
                                {"cve": cve, "model": f.module.MODEL, "run_id": run, "accepted": True})
            f.module.factor(paths, cve)

    def label_decisions(ended, unavailable=()):                                # the chains that ended, finalized
        for cve in ended:
            f.st._write(labels.folder(paths) / f"{cve}.json", {
                "status": "unavailable" if cve in unavailable else "complete", "ended": "at the cutoff",
                "stop": {"why": "the builder found no spec"} if cve in unavailable else None})
        assert labels.main(["disposition", *(x for c in ended for x in ("--cve", c)), "--final"]) == 0

    def exported(out, ends, *option):            # an export, then its freeze check, predict and the scorer's report
        assert f.module.main(["bundle", "--out", str(out), "--dispositions", str(ends), *option]) == 0
        assert f.module.main(["freeze-check", "--bundle", str(out)]) == 0
        assert f.st.main(["predict", "--bundle", str(out)]) == 0
        files = [str(out / "draws.jsonl"), str(out / "predictions.jsonl"), "--schedule", str(out / "targets.json")]
        assert scoring.main(["report", *files, "--out", str(out / "report.md"), "--decisions",
                             str(out / "decisions.json"), "--level", "method", "--twin-rule", "named_edit",
                             "--statuses", "accepted"]) == 0
        return files

    def score(ends, tag=""):            # the operator's dispositions, then the criterion's export and the criterion;
        file, out = tmp_path / f"dispositions{tag}.json", tmp_path / f"export{tag}"   # TAG: another run's folders
        file.write_text(json.dumps(ends))
        files = exported(out, file)
        for reading in ("installed", "factoring"):          # D-089: the primary reading, then reading 5 beside it
            assert fresh_criterion.main([*files, "--dispositions", str(file), "--empty-slot", reading, "--out",
                                         str(tmp_path / f"criterion{tag}-{reading}"), "--queue", ",".join(Q),
                                         "--reserves", ",".join(R)]) == 0
        primary, beside = (json.loads((tmp_path / f"criterion{tag}-{r}" / "criterion.json").read_text())
                           for r in ("installed", "factoring"))
        assert (primary["empty_slot"]["option"], beside["empty_slot"]["option"]) == ("installed", "factoring")
        assert beside["decision"] == primary["decision"]    # here every ladder selects a slot of the method's own
        return json.loads((out / "assembly.json").read_text()), primary

    def supplement():                     # D-090's export from the same dispositions file, through the same steps
        exported(s.supplementary, s.ends, "--supplementary")
        return json.loads((s.supplementary / "assembly.json").read_text())
    def ends_from_pairs(cves, **given):           # the operator's dispositions, read off `pairs` (review FD-010):
        capsys.readouterr()                        # a chain that ended unavailable is a label failure, a CVE without a
        assert f.module.main(["pairs", *(x for c in cves for x in ("--cve", c))]) == 0      # verified pair has none
        found = json.loads(capsys.readouterr().out)
        assert set(found) == set(cves)
        return {**{c: FAILED if v["why"] else NO_PAIR if v["pairs"] == 0 else SCORED for c, v in found.items()},
                **given}
    s.hosts, s.label_decisions, s.score, s.ends_from_pairs = hosts, label_decisions, score, ends_from_pairs
    s.supplement = supplement
    return s


def _exported(assembly):
    return [(e["schedule"], e["target"]) for e in assembly["exported"]]


def test_two_scorable_primaries_one_without_a_verified_pair_and_the_first_reserve_reach_the_criterion(sequence,
                                                                                                      capsys):
    """Review FD-004's case: the export holds exactly the cohort the rule admits, drawn from the queue's schedule and
    the first reserve's, and the scorer and the criterion decide it."""
    s = sequence
    s.hosts(*Q[1:], R[0], R[1])
    for name in ("fresh-v2", "fresh-v2-reserve-1", "fresh-v2-reserve-2"):
        assert s.f.module.main(["draws", "--name", name]) == 0
    s.pairless = {Q[1]}
    s.label_decisions((*Q, R[0], R[1]))
    ends = s.ends_from_pairs((*Q, R[0], R[1]))
    assert ends == {Q[0]: SCORED, Q[1]: NO_PAIR, Q[2]: SCORED, R[0]: SCORED, R[1]: SCORED}
    assembly, result = s.score(ends)
    assert _exported(assembly) == [("fresh-v2", Q[0]), ("fresh-v2", Q[2]), ("fresh-v2-reserve-1", R[0])]
    assert assembly["cohort"]["admitted"] == assembly["cohort"]["scored"] == [Q[0], Q[2], R[0]]
    assert assembly["cohort"]["source"]["sha256"] == file_sha256(s.ends)
    rows = [json.loads(x) for x in (s.out / "draws.jsonl").read_text().splitlines()]
    assert [(r["cve"], r["draw"]) for r in rows] == [(c, k) for c in (Q[0], Q[2], R[0]) for k in (1, 2)]
    assert json.loads((s.out / "labels_final.json").read_text())["chains"].keys() == {*Q, R[0], R[1]}
    assert s.predicted == [(c, k) for c in (Q[0], Q[2], R[0]) for k in (1, 2)]
    assert result["decision"] == "pass" and result["reserve_rule"]["scored"] == [Q[0], Q[2], R[0]]
    assert all(c["host"]["same"] for c in result["cves"].values())


def test_a_primary_only_export_reads_no_reserve_schedule(sequence):
    """FD-004: with three scorable primaries no reserve is admitted; the reserves' schedules, never built (the first
    reserve has no host), are not read, and the freeze check before predict checks the queue's schedule alone."""
    s = sequence
    s.hosts(*Q[1:])
    assert s.f.module.main(["draws"]) == 0
    assert not (s.f.st.root(s.paths, "fresh-v2-reserve-1") / "schedule.json").exists()
    s.label_decisions(Q)
    assembly, result = s.score(s.ends_from_pairs(Q))
    assert _exported(assembly) == [("fresh-v2", c) for c in Q]
    assert result["decision"] == "pass" and result["reserve_rule"]["scored"] == list(Q)


def test_a_ready_second_reserve_behind_an_unprepared_first_is_built_and_exported_on_its_own(sequence):
    """FD-004: the first reserve has no host, so its draws are refused, alone; the second's are built on their own, and
    with the first a label failure the rule admits the second, whose schedule alone the export and the freeze check
    read beside the queue's."""
    s = sequence
    s.hosts(*Q[1:], R[1])
    assert s.f.module.main(["draws"]) == 0
    with pytest.raises(SystemExit, match="holds no host"):
        s.f.module.main(["draws", "--name", "fresh-v2-reserve-1"])
    assert s.f.module.main(["draws", "--name", "fresh-v2-reserve-2"]) == 0
    s.pairless = {Q[1]}
    s.label_decisions((*Q, R[1]))
    assembly, result = s.score(s.ends_from_pairs((*Q, R[1]), **{R[0]: FAILED}))   # no host, no chain: a label failure
    assert _exported(assembly) == [("fresh-v2", Q[0]), ("fresh-v2", Q[2]), ("fresh-v2-reserve-2", R[1])]
    assert result["decision"] == "pass" and result["reserve_rule"]["scored"] == [Q[0], Q[2], R[1]]


def test_an_empty_cohort_is_exported_and_the_criterion_records_the_zero_cve_fail(sequence):
    """FD-007: when the rule admits no CVE, the export is empty but keeps the dispositions, and the documented steps
    reach the criterion's fail with no scored CVE (D-087, reading 8)."""
    s = sequence
    s.hosts(*Q[1:], R[0], R[1])
    for name in ("fresh-v2", "fresh-v2-reserve-1", "fresh-v2-reserve-2"):
        assert s.f.module.main(["draws", "--name", name]) == 0
    s.pairless = {*Q, R[0], R[1]}
    s.label_decisions((*Q, R[0], R[1]))
    ends = s.ends_from_pairs((*Q, R[0], R[1]), **{R[2]: FAILED})                # SW360's place: unprepared
    assert ends == {**dict.fromkeys((*Q, R[0], R[1]), NO_PAIR), R[2]: FAILED}
    assembly, result = s.score(ends)
    assert assembly["exported"] == [] and assembly["draws"] == 0
    assert assembly["cohort"]["dispositions"] == ends and assembly["cohort"]["admitted"] == []
    assert json.loads((s.out / "targets.json").read_text()) == [] and s.predicted == []
    assert (result["decision"], result["items"]["scorable"], result["cves_scored"]) == ("fail", False, [])


def test_a_first_reserve_with_no_verified_pair_passes_its_place_to_the_second_which_supplies_both_draws(sequence):
    """FD-010: the first reserve's chain completes, but with no verified pair, as `pairs` reports; the second reserve
    then takes the freed place and supplies both draws, the first none."""
    s = sequence
    s.hosts(*Q[1:], R[0], R[1])
    for name in ("fresh-v2", "fresh-v2-reserve-1", "fresh-v2-reserve-2"):
        assert s.f.module.main(["draws", "--name", name]) == 0
    s.pairless = {Q[1], R[0]}
    s.label_decisions((*Q, R[0], R[1]))
    ends = s.ends_from_pairs((*Q, R[0], R[1]))
    assert ends == {Q[0]: SCORED, Q[1]: NO_PAIR, Q[2]: SCORED, R[0]: NO_PAIR, R[1]: SCORED}
    assembly, result = s.score(ends)
    assert _exported(assembly) == [("fresh-v2", Q[0]), ("fresh-v2", Q[2]), ("fresh-v2-reserve-2", R[1])]
    rows = [json.loads(x) for x in (s.out / "draws.jsonl").read_text().splitlines()]
    assert [(r["cve"], r["draw"]) for r in rows if r["cve"] in R] == [(R[1], 1), (R[1], 2)]
    assert [x for x in s.predicted if x[0] in R] == [(R[1], 1), (R[1], 2)]
    assert result["decision"] == "pass" and result["reserve_rule"]["scored"] == [Q[0], Q[2], R[1]]


# -- D-090: the supplementary export of both prepared reserves, outside the criterion -------------------------------

def _built(s, *cves):
    """The hosts of CVES, then the draws of the queue's schedule and of both reserves'."""
    s.hosts(*cves)
    for name in ("fresh-v2", "fresh-v2-reserve-1", "fresh-v2-reserve-2"):
        assert s.f.module.main(["draws", "--name", name]) == 0


def test_naming_an_unreached_reserve_changes_neither_the_criterions_cohort_nor_its_export_nor_its_decision(sequence):
    """D-090: the dispositions file names both prepared reserves; with three scorable queued CVEs the rule reaches
    neither, so the criterion's export (its cohort, draws, hosts and diff dispositions) and its decision are those of a
    file that names the queue alone, and the supplementary export from the same file holds both reserves."""
    s = sequence
    _built(s, *Q[1:], R[0], R[1])
    s.label_decisions((*Q, R[0], R[1]))
    queue, both = s.ends_from_pairs(Q), s.ends_from_pairs((*Q, R[0], R[1]))
    assert queue == dict.fromkeys(Q, SCORED) and both == dict.fromkeys((*Q, R[0], R[1]), SCORED)
    alone, decided = s.score(queue, tag="-queue")
    named, again = s.score(both)
    same = ("exported", "draws", "bundle", "hosts", "diff_dispositions")
    assert {k: alone[k] for k in same} == {k: named[k] for k in same}
    assert [alone["cohort"][k] for k in ("admitted", "scored")] == [named["cohort"][k] for k in ("admitted", "scored")]
    assert named["cohort"]["admitted"] == named["cohort"]["scored"] == list(Q)
    body = lambda r: {k: v for k, v in r.items() if k not in ("command", "at", "inputs", "reserve_rule", "code")}
    assert body(decided) == body(again) and decided["reserve_rule"]["scored"] == again["reserve_rule"]["scored"]
    assert again["decision"] == "pass" and again["reserve_rule"]["dispositions"] == both
    supplementary = s.supplement()
    assert _exported(supplementary) == [("fresh-v2-reserve-1", R[0]), ("fresh-v2-reserve-2", R[1])]
    assert supplementary["rule"] == s.f.module.SUPPLEMENTARY_RULE and named["rule"] == s.f.module.RULE
    assert supplementary["cohort"]["supplementary"] and not named["cohort"]["supplementary"]
    assert supplementary["cohort"]["scored"] == list(R[:2])


def test_a_reserve_the_rule_reaches_is_in_both_exports_and_only_the_criterions_is_decided(sequence):
    """D-090: when a queued CVE frees its place, the reserve the rule admits is in the criterion's export and in the
    supplementary one, with the same draw records, and each export's predict scores it; the criterion decides from its
    own export alone."""
    s = sequence
    _built(s, *Q[1:], R[0], R[1])
    s.pairless = {Q[1]}
    s.label_decisions((*Q, R[0], R[1]))
    ends = s.ends_from_pairs((*Q, R[0], R[1]))
    assert ends == {Q[0]: SCORED, Q[1]: NO_PAIR, Q[2]: SCORED, R[0]: SCORED, R[1]: SCORED}
    assembly, result = s.score(ends)
    supplementary = s.supplement()
    assert _exported(assembly) == [("fresh-v2", Q[0]), ("fresh-v2", Q[2]), ("fresh-v2-reserve-1", R[0])]
    assert _exported(supplementary) == [("fresh-v2-reserve-1", R[0]), ("fresh-v2-reserve-2", R[1])]
    rows = lambda out: [json.loads(x) for x in (out / "draws.jsonl").read_text().splitlines()]
    assert [r for r in rows(s.out) if r["cve"] == R[0]] == [r for r in rows(s.supplementary) if r["cve"] == R[0]]
    assert [x for x in s.predicted if x[0] in R] == [(R[0], 1), (R[0], 2), (R[0], 1), (R[0], 2), (R[1], 1), (R[1], 2)]
    assert result["decision"] == "pass" and result["reserve_rule"]["scored"] == [Q[0], Q[2], R[0]]
    assert (s.supplementary / "report.md").is_file()


def test_the_supplementary_export_leaves_out_a_reserve_that_cannot_be_scored_and_needs_each_ones_disposition(
        sequence, tmp_path):
    """D-090: a prepared reserve whose disposition frees a place (here no verified pair) is left out of the
    supplementary export; the export is refused, with nothing written, when a prepared reserve has no disposition or
    when it is not decided from dispositions."""
    s = sequence
    _built(s, *Q[1:], R[0], R[1])
    s.pairless = {R[0]}
    s.label_decisions((*Q, R[0], R[1]))
    ends = s.ends_from_pairs((*Q, R[0], R[1]))
    assert (ends[R[0]], ends[R[1]]) == (NO_PAIR, SCORED)
    s.ends.write_text(json.dumps({c: e for c, e in ends.items() if c != R[1]}))
    with pytest.raises(SystemExit, match=f"{R[1]} has no disposition"):
        s.f.module.main(["bundle", "--out", str(tmp_path / "refused"), "--dispositions", str(s.ends),
                         "--supplementary"])
    with pytest.raises(SystemExit, match="decided from the operator's dispositions"):
        s.f.module.main(["bundle", "--out", str(tmp_path / "refused"), "--name", "fresh", "--supplementary"])
    assert not (tmp_path / "refused").exists()
    assembly, result = s.score(ends)
    supplementary = s.supplement()
    assert _exported(assembly) == [("fresh-v2", c) for c in Q] and result["decision"] == "pass"
    assert _exported(supplementary) == [("fresh-v2-reserve-2", R[1])]
    assert supplementary["cohort"]["admitted"] == supplementary["cohort"]["scored"] == [R[1]]


def _stand_in_runner(paths):
    """A CodeQL runner that keys a result as the real one does, by the query's pack and the database
    (`CodeQLRunner.query_key`)."""
    def pack(q):
        files = "".join(file_sha256(p) for p in sorted(Path(q).parent.glob("*.ql*")))
        return hashlib.sha256(files.encode()).hexdigest()[:16]
    return SimpleNamespace(db_root=paths.cache / "codeql-dbs", query_key=lambda db, q: f"{db.key}-{pack(q)}")


def _result(paths, key, done, *, wall=10, evaluation="2.5s", query="elsewhere/query.ql"):
    """One analysis in the result cache as `CodeQLRunner.analyze` leaves it: its logs, and its compile's start and its
    result's write at the given times."""
    import os
    r = paths.cache / "codeql-results" / key
    r.mkdir(parents=True)
    (r / "compile.stderr.log").write_text(f"Compiling query plan for {query}.\n")
    (r / "analyze.stderr.log").write_text(f"[1/1 eval {evaluation}] Evaluation done; writing results.\n")
    for name, at in (("compile.log", done - wall), ("LWT_RESULT.json", done)):
        (r / name).write_text("{}")
        os.utime(r / name, (at, at))
    return r


def _began(d):                                       # when the lane began draw D: its offer's first file
    return min(p.stat().st_ctime for p in (d.dir / "offer").rglob("*") if p.is_file())


def _ended(d):                                       # the write of its manifest
    return (d.dir / "manifest.json").stat().st_mtime


@pytest.fixture
def costed(fresh, monkeypatch):
    """CVE's two draws in the fresh world, its lane's log recording one complete run (as `lanes` keeps it), and the
    stand-in runner; both draws' offers wrote one identical pack."""
    w, f = fresh, fresh.fresh
    _run(w)
    (f.st.root(w.paths, "fresh") / f"lane-{CVE}.log").write_text(json.dumps(
        [{"draw": k, "status": "scored", "reason": "", "run_status": "complete"} for k in (1, 2)], indent=2) + "\n")
    runner = _stand_in_runner(w.paths)
    monkeypatch.setattr(f.st, "_runner", lambda paths: runner)
    w.cost = SimpleNamespace(key=lambda db, q: runner.query_key(SimpleNamespace(key=f"key-{CVE}-{db}"), Path(q)),
                             draws=_draws(w), cost=lambda out: f.module.cost(w.paths, out, ["fresh"]),
                             log=f.st.root(w.paths, "fresh") / f"lane-{CVE}.log")
    return w


def test_a_draws_analyses_are_the_distinct_keys_of_its_own_written_in_its_window(costed, tmp_path):
    """D-090, reviews FD-011, FD-014, FD-015 and FD-016: a draw counts each distinct result key of its own once (two
    identical packs, or two arms naming one pack, are one key) if its result was written inside its window, with their
    summed and longest times; the next draw does not count them. Its offer's packs are keyed on the reference database
    its offer names only, so their results on the other one are not its. A later evaluation of the same arm's path on
    another database, as predict makes, changes no cost, and neither its folder nor any label file is opened."""
    w, c = costed, costed.cost
    d1, d2 = c.draws
    pack = d1.dir / "offer" / "entries" / "CVE-2022-4244" / "entry" / "query.ql"
    shutil.copytree(pack.parent, d1.dir / "offer" / "consistency" / "entry")     # the winner's check: the same pack
    middle = (_began(d1) + _ended(d1)) / 2
    _result(w.paths, c.key("vulnerable", pack), middle, wall=70, evaluation="1m2.5s")
    _result(w.paths, "r-scoped_union-vulnerable", middle, wall=12, evaluation="962ms")    # one test for two arms
    _result(w.paths, c.key("fixed", pack), middle)                                 # never the offer's database
    before = c.cost(tmp_path / "before")
    later = _result(w.paths, "k-variant", _ended(d2) + 100, query=d1.dir / "arms" / "scoped_union" / "query.ql")
    record, opened = _opened(lambda: c.cost(tmp_path / "cost"))
    assert record["cves"] == before["cves"] and not [p for p in opened if str(later) in p]
    # code_state hashes every file under configs/ and prompts/ for the report's provenance (review FD-019, declined):
    # of these, the label builder's example (a development subject's specification) and the study split are
    # development files, never fresh or held-out data, and nothing of theirs feeds a cost
    assert {p for p in opened if any(m in p for m in (*LABEL_READS, "label_builder_example", "split.yaml"))} == {
        str(REPO_ROOT / "prompts" / "stage6" / "label_builder_example.py"), str(REPO_ROOT / "configs" / "split.yaml")}
    first, second = record["cves"][CVE]["draws"][1], record["cves"][CVE]["draws"][2]
    assert (first["analyses"], first["eval_s"], first["wall_s"], first["longest"]) == (
        2, pytest.approx(63.462), pytest.approx(82.0), {"wall_s": pytest.approx(70.0), "eval_s": 62.5})
    assert second["analyses"] == 0 and first["model_runs"]["runs"] == {} == second["model_runs"]["runs"]
    assert not first["restarted"] and first["start"]["from"] == "the first file its offer made"
    assert first["draw_s"] == pytest.approx(_ended(d1) - _began(d1), abs=0.1)


def test_results_on_either_side_of_a_manifest_belong_to_one_draw_and_a_draw_without_offer_files_to_its_own_keys(
        costed, tmp_path):
    """D-090, review FD-011: a result written just before a draw's manifest is that draw's; one written just after
    it, while the next draw runs, is the next draw's alone. A draw without offer files starts at the previous draw's
    manifest and counts only its recorded keys written after it."""
    w, c = costed, costed.cost
    d1, d2 = c.draws
    assert _began(d1) < _ended(d1) - 0.01 and _ended(d1) < _began(d2)
    _result(w.paths, "r-builtin-vulnerable", _ended(d1) - 0.01)
    _result(w.paths, "r-original-vulnerable", (_began(d2) + _ended(d2)) / 2)
    first, second = c.cost(tmp_path / "cost")["cves"][CVE]["draws"].values()
    assert (first["analyses"], second["analyses"]) == (1, 1)
    assert (first["edges"][0]["from_end_s"], first["edges"][0]["counted"]) == (pytest.approx(-0.01), True)
    shutil.move(d2.dir / "offer", tmp_path / "offer-aside")
    second = c.cost(tmp_path / "again")["cves"][CVE]["draws"][2]
    assert second["start"]["from"] == "the previous draw's manifest"
    assert datetime.fromisoformat(second["start"]["at"]).timestamp() == pytest.approx(_ended(d1), abs=1e-3)
    assert (second["analyses"], second["wall_s"]) == (1, pytest.approx(10.0))


def test_a_lane_that_did_not_run_once_or_work_before_a_draws_start_marks_it_restarted(costed, tmp_path):
    """D-090, review FD-013: a lane whose log records anything but one complete run (a stop, an error, a second run)
    marks its draws restarted, their cost a lower bound; so does a result of a draw's own keys written after it could
    begin (its schedule's last preparation) and before its offer's first file, which only an earlier attempt writes."""
    import os
    w, c = costed, costed.cost
    d1, _ = c.draws
    assert not any(d["restarted"] for d in c.cost(tmp_path / "once")["cves"][CVE]["draws"].values())
    record = json.loads(c.log.read_text())
    c.log.write_text("lwt: SIGTERM: stopping; waiting for this process's run-owned processes\n"
                     + json.dumps(record, indent=2) + "\n")
    got = c.cost(tmp_path / "stopped")["cves"][CVE]
    assert got["lane"] == {"records": 1, "other_output": True, "complete": True, "once": False}
    assert all(d["restarted"] for d in got["draws"].values())
    assert f"otherwise: {CVE} (1 record(s), other output)." in (tmp_path / "stopped" / "cost.md").read_text()
    c.log.write_text(json.dumps(record[:1]) + "\n" + json.dumps(record) + "\n")                # a second run
    assert c.cost(tmp_path / "twice")["cves"][CVE]["lane"] == {"records": 2, "other_output": False,
                                                                "complete": True, "once": False}
    c.log.write_text(json.dumps(record) + "\n")
    could = max(p.stat().st_mtime for d in c.draws
                for p in (*(d.dir / "controls").glob("*.json"), d.dir / "factoring.read.json"))
    shutil.copytree(d1.dir / "offer", tmp_path / "offer")                          # the retry's offer, made anew
    shutil.rmtree(d1.dir / "offer")
    shutil.copytree(tmp_path / "offer", d1.dir / "offer")
    os.utime(d1.dir / "manifest.json", (_began(d1) + 5, _began(d1) + 5))
    assert could < _began(d1)
    _result(w.paths, c.key("vulnerable", next((d1.dir / "offer").rglob("query.ql"))), (could + _began(d1)) / 2)
    first = c.cost(tmp_path / "retried")["cves"][CVE]["draws"][1]
    assert first["restarted"] and first["analyses"] == 0
    text = (tmp_path / "retried" / "cost.md").read_text()
    assert "restarted: lower bound" in text and f"lower bound): {CVE} draw 1." in text


def test_the_factoring_reports_its_window_and_checks_once_accepted_or_rejected_and_counts_identical_packs_once(
        costed, tmp_path):
    """D-090, review FD-012: the factoring, shared by both draws, is the method's one model call: its window and its
    CodeQL checks (QLCoder's query on both reference databases before the window, the factored query on both after
    it), apart and together, found from its factor_summary.json even when it was rejected and its draws record no
    database; QLCoder's query and a factored query keyed alike count once."""
    import os
    w, c, f = costed, costed.cost, costed.fresh
    factoring = json.loads((f.host / "factoring.json").read_text())
    summary = w.paths.runs / factoring["run_id"] / "factor_summary.json"
    summary.write_text(json.dumps({**json.loads(summary.read_text()), "invocations": [{"wall_s": 10.0}]}))
    began = (f.host / "factoring.run").stat().st_mtime
    original = Path(json.loads((f.host / "synthesis.json").read_text())["query"])
    for db in ("vulnerable", "fixed"):
        _result(w.paths, c.key(db, original), began, wall=5, evaluation="3s")
        _result(w.paths, c.key(db, factoring["host"]["query"]), began, wall=7, evaluation="4s")
    record = c.cost(tmp_path / "cost")
    got = record["cves"][CVE]["factoring"]
    assert (got["status"], got["window"]["invocations"], got["window"]["wall_s"]) == ("accepted", 1, 10.0)
    assert (got["checks"]["analyses"], got["checks"]["eval_s"], got["checks"]["wall_s"], got["total_wall_s"]) == (
        4, 14.0, pytest.approx(24.0), pytest.approx(34.0))
    assert not got["keyed_alike"] and all(d["analyses"] == 0 for d in record["cves"][CVE]["draws"].values())
    assert record["cves"][CVE]["synthesis"]["run"] == f.run_id

    def host(name, status, mine, factored):          # a host folder whose factoring ran from T to T + 100 s
        where, run = tmp_path / name, f"f-{name}"
        where.mkdir()
        (w.paths.runs / run).mkdir(parents=True)
        (w.paths.runs / run / "factor_summary.json").write_text(json.dumps({
            "invocations": [{"wall_s": 10.0}], "factored": str(factored),
            "reference": {f"reference-{v}": {"db": f"key-{CVE}-{v}"} for v in ("vulnerable", "fixed")}}))
        (where / "synthesis.json").write_text(json.dumps({"run_id": "q", "query": str(mine)}))
        (where / "factoring.run").write_text(run)
        (where / "factoring.json").write_text(json.dumps({"run_id": run, "status": status}))
        t = began + 1000 * len(name)
        os.utime(where / "factoring.run", (t, t))
        os.utime(where / "factoring.json", (t + 100, t + 100))
        return where, t

    def pack(name, text):                              # a copy of QLCoder's pack, its query changed by TEXT
        q = tmp_path / name / "query.ql"
        shutil.copytree(original.parent, q.parent)
        q.write_text(q.read_text() + f"\n// {text}\n")
        return q
    for name, status, alike in (("rejected", "rejected", False), ("alike", "accepted", True)):
        mine = pack(f"{name}-original", name)
        factored = pack(f"{name}-factored", name if alike else f"{name}, factored")
        where, t = host(name, status, mine, factored)
        for k in {c.key(db, q) for db in ("vulnerable", "fixed") for q in (mine, factored)}:
            _result(w.paths, k, t + 50)
        got = f.module.factoring_cost(w.paths, f.st._runner(w.paths), where, [], None)
        run = 2 if alike else 4
        assert (got["status"], got["checks"]["analyses"], got["keyed_alike"]) == (status, run, alike)
        assert got["total_wall_s"] == pytest.approx(10.0 + 10.0 * run)


def test_a_first_draw_without_offer_files_starts_at_its_schedules_last_preparation(sequence, monkeypatch, tmp_path):
    """D-090, reviews FD-013 and FD-015: the lanes start together once every queued CVE is prepared, so a first draw
    without offer files starts at the schedule's last preparation, another CVE's here, and says it is an upper bound.
    """
    import os
    s = sequence
    s.hosts(*Q[1:])
    assert s.f.module.main(["draws"]) == 0
    monkeypatch.setattr(s.f.st, "_runner", lambda paths: _stand_in_runner(paths))
    draws = s.f.st.draws(s.paths, "fresh-v2")
    last = next(d for d in draws if d.cve == Q[2]).dir / "controls" / "scratch.json"
    os.utime(last, (last.stat().st_mtime + 5, last.stat().st_mtime + 5))           # the last CVE prepared last
    first = next(d for d in draws if d.cve == Q[0] and d.k == 1)
    shutil.move(first.dir / "offer", tmp_path / "offer-aside")
    got = s.f.module.cost(s.paths, tmp_path / "cost", ["fresh-v2"])["cves"][Q[0]]["draws"][1]
    assert got["start"]["from"] == "the schedule's last preparation (an upper bound)"
    assert datetime.fromisoformat(got["start"]["at"]).timestamp() == pytest.approx(last.stat().st_mtime, abs=1e-3)
    text = (tmp_path / "cost" / "cost.md").read_text()
    assert f"{Q[0]} draw 1 (the schedule's last preparation (an upper bound))" in text


def test_times_are_summed_and_compared_unrounded_and_printed_in_whole_seconds(costed, tmp_path):
    """D-090, review FD-018: a draw's times are summed, and its longest analysis picked, from the raw durations, then
    printed once, in whole seconds: of 10.041 s and 10.049 s the longest is the 10.049 s analysis, with its 8 s of
    CodeQL evaluation, and 10.041 s, 10.049 s and 33.392 s total 53.482 s."""
    w, c = costed, costed.cost
    d1, d2 = c.draws
    one, two = (_began(d1) + _ended(d1)) / 2, (_began(d2) + _ended(d2)) / 2
    _result(w.paths, "r-scoped_union-vulnerable", one, wall=10.041, evaluation="1s")
    _result(w.paths, "r-builtin-vulnerable", one, wall=10.049, evaluation="8s")
    for key, wall in (("r-original-vulnerable", 10.041), ("r-scoped_union-fixed", 10.049), ("r-builtin-fixed", 33.392)):
        _result(w.paths, key, two, wall=wall, evaluation="3s")
    first, second = c.cost(tmp_path / "cost")["cves"][CVE]["draws"].values()
    assert first["longest"] == {"wall_s": pytest.approx(10.049, abs=1e-6), "eval_s": 8.0}
    assert (second["analyses"], second["wall_s"]) == (3, pytest.approx(53.482, abs=1e-6))
    text = (tmp_path / "cost" / "cost.md").read_text()
    assert f"| {CVE} | 1 | 2 | 9 s | 20 s | 10 s (CodeQL eval 8 s) |" in text
    assert f"| {CVE} | 2 | 3 | 9 s | 53 s | 33 s (CodeQL eval 3 s) |" in text


def test_the_edge_cases_render_from_cost_json_and_leave_with_their_records(costed, tmp_path):
    """D-090, review FD-017: the edge-case section is rendered from cost.json alone: each bullet names its cases (lane
    runs, restarted draws, fallback starts, results near a window's edge, counted or not, and the factorings not
    accepted, keyed alike or with more than one window), and a case removed from the record leaves the section."""
    c, render = costed.cost, costed.fresh.module.cost_text
    c.cost(tmp_path / "cost")
    record = json.loads((tmp_path / "cost" / "cost.json").read_text())
    x = record["cves"][CVE]
    x["lane"].update(records=2, once=False)
    x["draws"]["1"].update(restarted=True, edges=[{"key": "k1", "from_start_s": 30.0, "from_end_s": -0.25,
                                                   "counted": True}])
    x["draws"]["2"].update(start={"at": None, "from": "the previous draw's manifest"},
                           edges=[{"key": "k2", "from_start_s": -0.5, "from_end_s": -40.0, "counted": False}])
    x["factoring"].update(status="rejected", keyed_alike=True, edges=[])
    x["factoring"]["window"]["invocations"] = 2
    cases = render(record).split("## Edge cases in these records")[1]
    for line in (f"; otherwise: {CVE} (2 record(s)).", f"lower bound): {CVE} draw 1.",
                 f"(no offer file): {CVE} draw 2 (the previous draw's manifest).",
                 f"{CVE} draw 1: a result 0.25 s before its manifest (counted); "
                 f"{CVE} draw 2: a result 0.50 s before its start (not counted).",
                 f"Factorings not accepted: {CVE} (rejected); with QLCoder's query and the factored query keyed alike "
                 f"(fewer than four checks): {CVE}; with more than one model window: {CVE};"):
        assert line in cases
    x["lane"].update(records=1, once=True)
    x["draws"]["1"].update(restarted=False, edges=[])
    x["draws"]["2"].update(start={"at": None, "from": "the first file its offer made"}, edges=[])
    x["factoring"].update(status="accepted", keyed_alike=False)
    x["factoring"]["window"]["invocations"] = 1
    cases = render(record).split("## Edge cases in these records")[1]
    for line in (f"nothing else for {CVE}; otherwise: none.", "lower bound): none.", "(no offer file): none.",
                 "sub-second write times): none.", "Factorings not accepted: none; with QLCoder's query and the "
                 "factored query keyed alike (fewer than four checks): none; with more than one model window: none;"):
        assert line in cases


def test_pairs_names_a_finished_chain_that_ended_unavailable(sequence, capsys):
    """FD-008: `pairs` shows the reason of a chain that ended unavailable, which predict leaves out, even where the
    evaluator could load its cohort; a pairless CVE shows zero pairs."""
    s = sequence
    s.pairless = {Q[1]}
    s.label_decisions(Q, unavailable=(Q[0],))
    assert s.f.module.main(["pairs", *(x for c in Q for x in ("--cve", c))]) == 0
    assert json.loads(capsys.readouterr().out) == {Q[0]: {"pairs": None, "why": "the builder found no spec"},
                                                   Q[1]: {"pairs": 0, "why": None}, Q[2]: {"pairs": 3, "why": None}}


def test_the_verified_pairs_that_decide_no_verified_pair_are_the_scorers(monkeypatch, tmp_path):
    """`pairs`: each CVE's verified pairs in the scorer's primary label_cve view, from its loaded cohort (faked here,
    as the scorer's tests do); a CVE whose twins were never checked has none, one without a spec is unavailable."""
    import fresh_host
    from lwt import stage6_scoring as scoring
    from test_fresh_criterion import CHECKS, OP, VARIANTS
    spec = SimpleNamespace(operation=__import__("lwt.challenges", fromlist=["Operation"]).Operation(*OP),
                           operation_call=None)
    cohorts = {"CVE-A": (VARIANTS, CHECKS), "CVE-B": (VARIANTS, []), "CVE-C": "no spec: none installed"}
    monkeypatch.setattr(scoring, "load_cohort", lambda paths, cve, statuses, unavailable: {
        "spec": spec if not isinstance(cohorts[cve], str) else cohorts[cve], "loaded": cohorts[cve],
        "databases": {}, "writes": {}})
    monkeypatch.setattr(__import__("lwt.stage6_labels", fromlist=["ready"]), "ready", lambda paths, cves: {})
    got = fresh_host.verified_pairs(LwtPaths(tmp_path / "repo", tmp_path / "data"), ["CVE-A", "CVE-B", "CVE-C"])
    assert got == {"CVE-A": {"pairs": 3, "why": None}, "CVE-B": {"pairs": 0, "why": None},
                   "CVE-C": {"pairs": None, "why": "no spec: none installed"}}
