"""scripts/stage6_scale_check.py: the pair-test scale check's selection and scoring (docs/STAGE6_SCALE_CHECK.md).
Offline: no model, no CodeQL."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from lwt import memory
from lwt.config import REPO_ROOT, LwtPaths
from lwt.evaluate import script

sc = script("stage6_scale_check")


def test_the_selection_is_the_replication_without_the_sources_and_their_groups(tmp_path):
    kept, dropped = sc.select(LwtPaths(repo=tmp_path, data=tmp_path / "data"))   # repository records only
    assert len(kept) == 35 and len(kept) + len(dropped) == 40
    assert {d["cve"] for d in dropped} == {"CVE-2018-1002200", "CVE-2018-1002201", "CVE-2018-1002202",
                                           "CVE-2022-4244", "CVE-2023-37460"}
    assert all(k["run_id"].startswith(f"q-{k['cve']}-claude-sonnet-5-5-") for k in kept)
    subjects = sc.target_subjects(kept)
    sources = [c for c, s in subjects.items() if s["role"] in memory.CONSTRUCTION_ROLES]
    assert not [(k["cve"], c) for k in kept for c in sources if memory.shared(subjects[c], subjects[k["cve"]],
                                                                              memory.GROUPS)]


def test_no_held_out_target_is_in_the_cohort_and_d075_leaves_it_as_run(tmp_path):
    """The cohort is the replication set less the sources, whatever roles the split later gives its CVEs: D-075's four
    course holdouts stay in it, and none of the main study's held-out targets or the paper holdouts is in it."""
    import yaml
    kept = {k["cve"] for k in sc.select(LwtPaths(repo=tmp_path, data=tmp_path / "data"))[0]}
    split = yaml.safe_load((REPO_ROOT / "configs" / "split.yaml").read_text())["subjects"]
    targets = sc.held_out_targets(split)
    assert {split[c]["repository"] for c in targets if split[c]["role"] == "course_holdout"} == set(sc.HELD_OUT)
    assert any(split[c]["role"] == "paper_holdout" for c in targets) and not set(targets) & kept
    assert {"CVE-2020-8570", "CVE-2023-45277", "CVE-2023-45278", "CVE-2025-46096"} <= kept
    with pytest.raises(SystemExit):                     # a split without djl's target: the check cannot be empty
        sc.held_out_targets({c: v for c, v in split.items() if v["repository"] != "deepjavalibrary/djl"})


def test_the_query_is_the_accepted_one_else_the_last_compiling_one():
    its = [{"compiled": True, "query_path": "/q1.ql"}, {"compiled": True, "query_path": "/q2.ql"},
           {"compiled": False, "query_path": "/q3.ql"}]
    assert sc.original_query({"accepted": True, "final_query": "/f.ql", "iterations": its}) == (
        "accepted", Path("/f.ql"), None)
    assert sc.original_query({"accepted": False, "iterations": its}) == (
        "rejected", Path("/q2.ql"), "no query passed the pair test")
    assert sc.original_query({"accepted": False, "iterations": its[2:]})[:2] == ("missing", None)


def test_cwe_22_and_cwe_022_take_the_same_built_in_slot():     # review S6-SC-002
    assert sc.cwe_key("CWE-22") == sc.cwe_key("CWE-022") == "CWE-022"
    assert sc.builtin_slot("CWE-22") == sc.builtin_slot("CWE-022")


def _measured(vuln_tp: int, fixed_tp: int, fixed_results: int = 0, error: str | None = None,
              evaluated: bool = True) -> dict:
    def side(tp: int, results: int) -> dict:
        if error:
            return {"ran": False, "error_kind": error, "upstream": None, "local": None}
        return {"ran": True, "error_kind": None,
                "upstream": {"evaluated": evaluated, "recall_method": tp > 0, "num_tp_results_method": tp,
                             "num_results": results},
                "local": {"positive": tp > 0, "alerts_in_target": tp, "alerts_at_sink": 0,
                          "alerts_elsewhere": results - tp}}
    return {"vulnerable": side(vuln_tp, vuln_tp), "fixed": side(fixed_tp, fixed_results)}


def test_the_pair_rule_is_the_replications():          # S6-SC-004, S6-SC-005
    assert sc.pair(_measured(1, 0, 4), False) == "pass"
    assert sc.pair(_measured(1, 1, 4), False) == "fail"
    assert sc.pair(_measured(0, 0), False) == "fail"
    assert sc.pair(_measured(1, 0, error="compile"), False) == "fail"            # upstream's first condition
    assert sc.pair(_measured(1, 0, error="query_timeout"), False) == "error"
    assert sc.pair(_measured(1, 0, evaluated=False), False) == "error"           # the adapter's D-031 check
    assert sc.pair(_measured(1, 0), True) == "unscorable"


def test_missing_fixed_side_measurements_are_null_never_zero():      # S6-SC-007
    assert sc.fixed_counts(_measured(1, 2, 7), False) == {"fixed_in_fix_upstream": 2, "fixed_outside_upstream": 5,
                                                          "fixed_in_fix_local": 2, "fixed_outside_local": 5}
    assert sc.fixed_counts(_measured(1, 2, 7), True) == dict.fromkeys(sc.COUNTS)         # no fix method to be inside
    assert sc.fixed_counts(_measured(1, 0, error="query_timeout"), False) == dict.fromkeys(sc.COUNTS)
    assert sc.fixed_counts(None, False) == dict.fromkeys(sc.COUNTS)
    half = sc.fixed_counts(_measured(1, 2, 7, evaluated=False), False)
    assert half["fixed_in_fix_upstream"] is None and half["fixed_in_fix_local"] == 2


def _pack(root: Path, slot: str) -> dict:
    """A frozen pack: the same query.ql in every pack, its slot library as given (as Stage 6's swaps are)."""
    from lwt.stage6_target import _hashes
    (root / "q").mkdir(parents=True)
    (root / "qlpack.yml").write_text("name: q\n")
    (root / "q" / "query.ql").write_text("import ContainmentGuard\nselect 1\n")
    (root / "q" / "ContainmentGuard.qll").write_text(slot)
    return {"status": "built", **_hashes(root / "q" / "query.ql")}


def test_each_arm_gets_its_own_packs_prediction_whatever_its_query_file(tmp_path, monkeypatch):   # S6-SC-001
    """Two swaps with the same query.ql and different slot libraries are two predictions, in evaluate() and in the
    table: the pack digest keys them, never the query file's hash."""
    from lwt import refine_run, stage6_target
    arms = {"original": _pack(tmp_path / "original", "// original\n"), "none": _pack(tmp_path / "none", "none()"),
            "builtin": _pack(tmp_path / "builtin", "builtin()")}
    assert arms["none"]["hash"] == arms["builtin"]["hash"] and arms["none"]["pack_digest"] != arms["builtin"]["pack_digest"]
    alerts = {"// original\n": (1, 1), "none()": (4, 3), "builtin()": (2, 0)}        # (vulnerable, fixed) in a fix method

    def slot_of(path: Path) -> str:
        return (Path(path).parent / "ContainmentGuard.qll").read_text() if Path(path).name == "query.ql" else "std"
    cases = [SimpleNamespace(case_id=f"reference-{v}", db=v) for v in sc.VERSIONS]
    monkeypatch.setattr(refine_run, "public_reference_cases", lambda paths, cve: cases)
    monkeypatch.setattr(refine_run, "case_row", lambda runner, q, c: {
        "positive": alerts.get(slot_of(q), (0, 0))[c.db == "fixed"] > 0,
        "alerts_in_target": alerts.get(slot_of(q), (0, 0))[c.db == "fixed"], "alerts_at_sink": 0, "alerts_elsewhere": 5})
    runner = SimpleNamespace(codeql_home=tmp_path / "codeql",
                             analyze=lambda db, q: SimpleNamespace(sarif_path=Path(f"{q}#{db}")))
    monkeypatch.setattr(stage6_target, "_runner", lambda paths: runner)

    class Matcher:
        fixed_methods = ["F.java:F:m"]

        def __init__(self, *a):
            pass

        def evaluate(self, sarif, version, name):
            query, db = str(sarif).split("#")
            hits = alerts.get(slot_of(Path(query)), (0, 0))[db == "fixed"]
            return {"evaluated": True, "recall_method": hits > 0, "num_tp_results_method": hits, "num_results": hits + 5}
    monkeypatch.setattr(sc, "UpstreamMatcher", Matcher)
    paths = LwtPaths(repo=tmp_path, data=tmp_path / "data")
    cve = sc.select(paths)[0][0]["cve"]
    base = sc.folder(paths) / cve
    tables = [{**arms, "learned": {**arms["original"], "status": "fallback"}}]
    predictions = sc.evaluate(paths, cve, "run", tables, base)
    assert len([k for k in predictions["packs"] if not k.startswith("standard:")]) == 3
    for i, _ in enumerate(sc.FIT_NAMES, 1):
        (base / f"fit{i}").mkdir(parents=True)
        (base / f"fit{i}" / "arms.json").write_text(json.dumps({"arms": tables[0]}))
        (base / f"fit{i}" / "offer.json").write_text(json.dumps({"status": "fallback", "why": "no eligible entry"}))
    (base / "predictions.json").write_text(json.dumps(predictions))
    fix = {k["cve"]: ["F.java:F:m"] for k in sc.select(paths)[0]}
    got = {r["arm"]: r for r in sc.rows(paths, fix) if r["cve"] == cve and r["fit"] == "fit1"}
    assert (got["none"]["pair"], got["none"]["fixed_in_fix_upstream"], got["none"]["fixed_outside_upstream"]) == (
        "fail", 3, 5)
    assert (got["builtin"]["pair"], got["builtin"]["fixed_in_fix_upstream"]) == ("pass", 0)
    assert (got["learned"]["pair"], got["learned"]["fixed_in_fix_upstream"]) == ("fail", 1)    # the original's pack
    assert got["learned_no_conditions"]["pair"] == "not built"
    sc.table(paths, tmp_path / "out", fix)                  # the generated tables, the other 34 CVEs not run
    md = (tmp_path / "out" / "scale_check.md").read_text()
    assert "| fit1 | original | 0 | 1 | 0 | 0 | 0 | 34 | – | 1; 0 / 0; 0; 0 |" in md
    assert "| fit1 | builtin | 1 | 1 | 0 | 0 | 0 | 34 | 1; 1 / 0; 1; 0 | 1; 1 / 0; 1; 0 |" in md     # a rescue
    assert "| – | standard CodeQL | 0 | 1 | 0 | 0 | 0 | 34 | 1; 0 / 0; 0; 0 | – |" in md
    assert "| fit1 | none | 3 / 5 (1) |" in md                       # inside / outside the fix methods (n)
    sc.diffs(paths, tmp_path / "out")
    assert f"| {cve} | not run | – | – |" in (tmp_path / "out" / "scale_check_diffs.md").read_text()


def test_unscorable_pairs_errors_and_missing_measurements_stay_apart():     # S6-SC-004, S6-SC-007
    def row(cve: str, arm: str, pair: str, fit: str = "fit1", fixed: int | None = 0) -> dict:
        return {"cve": cve, "fit": fit, "arm": arm, "pair": pair, "replication_accepted": pair == "pass",
                "factoring": "accepted", "unscorable": pair == "unscorable", "offer": "fallback",
                "offer_why": "no eligible entry", "offered": "", "compiles": pair != "not built" or None,
                **dict.fromkeys(sc.COUNTS, None if pair == "unscorable" else fixed)}
    table = []
    for cve, original, learned, fixed in (("A", "fail", "pass", 0), ("B", "pass", "fail", 2), ("C", "unscorable",
                                           "unscorable", 0), ("D", "pass", "error", None)):
        for fit in sc.FIT_NAMES:
            table += [row(cve, "original", original, fit), row(cve, "learned", learned, fit,
                                                               fixed if learned != "error" else None)]
            table += [row(cve, arm, "not built", fit, None) for arm in sc.ARMS if arm not in ("original", "learned")]
        table.append(row(cve, "standard CodeQL", original, "", 1) | {
            "local_pair": original, "frozen_accepted": "no", "frozen_fixed_in_fix_local": 1,
            "frozen_fixed_outside_local": 2})
    s = sc.summary(table)
    learned = s["fit1"]["learned"]
    assert (learned["passes"], learned["evaluated"], learned["errors"], learned["unscorable"]) == (1, 2, 1, 1)
    both = {"n": 2, "passes": 1, "base_passes": 1, "only": 1, "base_only": 1}      # A and B; C unscorable, D an error
    assert learned["vs_original"] == both and learned["vs_standard"] == both
    assert s["fit1"]["original"]["vs_original"] is None
    up = learned["fixed"]["replication"]
    assert (up["in"], up["n"]) == (2, 2)                     # C is unscorable and D's fixed side missing: neither is 0
    assert (up["same_n"], up["same_in"], up["standard_in"]) == (2, 2, 2)      # standard CodeQL on the same CVEs
    local = learned["fixed"]["local"]
    assert (local["frozen_n"], local["frozen_in"], local["frozen_out"]) == (2, 2, 4)    # condition_s.csv's, on A and B
    assert s["fit1"]["none"]["not_built"] == 4 and s["fit1"]["none"]["fixed"]["replication"]["n"] == 0
    assert s["unscorable"] == ["C"] and s["cves"] == 4
    assert (s["standard"]["passes"], s["standard"]["evaluated"], s["standard"]["unscorable"]) == (2, 3, 1)
    assert s["standard"]["vs_original"] == {"n": 3, "passes": 2, "base_passes": 2, "only": 0, "base_only": 0}
    assert s["archived"] == {"scorable": 3, "n": 3, "passes": 0, "base_passes": 2, "only": 0, "base_only": 2}
    assert s["standard"]["replication_differs_from_frozen"] == ["B", "D"]


def test_method_hit_parity_lists_each_disagreement():      # S6-SC-005
    m = _measured(1, 0, 3)
    m["vulnerable"]["local"]["alerts_in_target"] = 0                    # the local matcher misses the vulnerable hit
    got = sc.parity({"X": {"packs": {"d": m}}, "Y": {"packs": {"d": m}}}, {"X"})
    assert got["counts"] == {"fixed: neither": 1, "vulnerable: replication only": 1}
    assert got["differ"] == [{"cve": "X", "query": "d", "version": "vulnerable", "replication": 1, "local": 0}]


def test_the_replication_matcher_reproduces_the_replications_verdicts(data_root, tmp_path):     # S6-SC-005
    """Upstream's evaluation, loaded as UpstreamMatcher loads it, on a replication run's archived SARIFs gives that
    run's recorded evaluations, method hits, result counts and verdicts on both versions (in a subprocess:
    configure_upstream changes the environment)."""
    runs = sorted((data_root / "runs").glob("q-CVE-2023-46749-claude-sonnet-5-5-*")) if (data_root / "runs").is_dir() else []
    if not runs:
        pytest.skip("the replication run of CVE-2023-46749 is not on this machine")
    code = f"""
import json, sys
from pathlib import Path
sys.path.insert(0, {str(REPO_ROOT / 'scripts')!r})
import stage6_scale_check as sc
from lwt.config import LwtPaths
run = Path({str(runs[0])!r})
m = sc.UpstreamMatcher(LwtPaths.from_env(), "CVE-2023-46749", run.name, Path({str(tmp_path / 'upstream')!r}))
results = next((run / "qlcoder" / "output").glob("*/results"))
out = []
for it in json.loads((run / "run_summary.json").read_text())["iterations"]:
    n, got = it["iteration"], {{}}
    for v in sc.VERSIONS:
        (sarif,) = sorted(results.glob(f"CVE-2023-46749-query-iter-{{n}}_{{v}}*results.sarif"))
        got[v] = m.evaluate(sarif, v, f"iter{{n}}")
    verdict = sc.pair({{v: {{"ran": True, "error_kind": None, "upstream": got[v]}} for v in sc.VERSIONS}}, False)
    out.append([[got[v][k] for v in sc.VERSIONS for k in ("evaluated", "recall_method", "num_results")] + [verdict == "pass"],
                [it[f"{{t}}_{{k}}"] for t in ("vuln", "fixed") for k in ("evaluated", "recall_method", "results")]
                + [it["success"]]])
print(json.dumps(out))
"""
    got = json.loads(subprocess.run([sys.executable, "-c", code], capture_output=True, text=True,
                                    check=True).stdout.strip().splitlines()[-1])
    assert len(got) == 2 and all(mine == recorded for mine, recorded in got)
    assert [recorded[-1] for _, recorded in got] == [False, True]          # one fail and one pass reproduced


def test_the_replication_matcher_reproduces_upstreams_own_evaluations(data_root, tmp_path):     # S6-SC-005
    """`reproduce` on a replication run: each archived SARIF's recall, method hits and results equal the evaluation
    upstream wrote beside it during the replication."""
    runs = sorted((data_root / "runs").glob("q-CVE-2023-46749-claude-sonnet-5-5-*")) if (data_root / "runs").is_dir() else []
    if not runs:
        pytest.skip("the replication run of CVE-2023-46749 is not on this machine")
    p = subprocess.run([sys.executable, str(REPO_ROOT / "scripts" / "stage6_scale_check.py"), "reproduce", "--cve",
                        "CVE-2023-46749", "--out", str(tmp_path)], capture_output=True, text=True)
    got = json.loads(p.stdout[p.stdout.index("{"):])
    assert p.returncode == 0 and got["checked"] == {"same": 4} and not got["not_same"], got


def test_a_rate_limit_pauses_the_run(tmp_path, monkeypatch):
    """A factoring stopped by a rate limit is seen, and while the pause file exists `run` starts no CVE."""
    paths = LwtPaths(repo=tmp_path, data=tmp_path / "data")
    (sc.folder(paths) / "CVE-1").mkdir(parents=True)
    (sc.folder(paths) / "CVE-1" / "factoring.json").write_text(json.dumps({"status": "stopped",
                                                                          "error_kind": "rate_limited"}))
    assert sc.rate_limited(paths, "CVE-1") and not sc.rate_limited(paths, "CVE-2")
    (sc.folder(paths) / sc.PAUSE).write_text(json.dumps({"rate_limited": ["CVE-1"]}))
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: pytest.fail("a CVE was started while paused"))
    assert sc.run(paths, ["CVE-2"], 2) == 3


def test_a_rate_limited_factoring_stops_new_starts(tmp_path, monkeypatch):
    paths, started = LwtPaths(repo=tmp_path, data=tmp_path / "data"), []

    class Proc:                                     # a CVE process: A's factoring is stopped by a rate limit
        def __init__(self, args, **kw):
            cve = args[args.index("--cve") + 1]
            started.append(cve)
            (sc.folder(paths) / cve).mkdir(parents=True, exist_ok=True)
            (sc.folder(paths) / cve / "factoring.json").write_text(json.dumps(
                {"status": "stopped", "error_kind": "rate_limited"} if cve == "A" else {"status": "accepted"}))
            self.returncode = 0

        def poll(self):
            return 0
    monkeypatch.setattr(subprocess, "Popen", Proc)
    monkeypatch.setattr(sc.time, "sleep", lambda s: None)
    assert sc.run(paths, ["A", "B", "C"], 1) == 3 and started == ["A"]
    assert json.loads((sc.folder(paths) / sc.PAUSE).read_text())["rate_limited"] == ["A"]


def test_scorability_comes_from_the_annotations_and_the_archived_baselines_check(data_root, tmp_path):   # S6-SC-004, 007
    """Upstream's production fix methods make 34 of the 35 CVEs scorable, before any prediction exists; on them the
    archived baselines (the replication's acceptance, condition_s.csv's) give QLCoder 29 passes, standard CodeQL 2, and
    standard CodeQL against QLCoder 0 rescues and 27 regressions."""
    if not (data_root / "runs").is_dir():
        pytest.skip("the replication runs are not on this machine")
    fix = sc.production(LwtPaths.from_env())
    assert len(fix) == 35 and [c for c, m in fix.items() if not m] == ["CVE-2021-29425"]
    s = sc.summary(sc.rows(LwtPaths(repo=tmp_path, data=tmp_path / "data"), fix))      # no records: nothing measured
    assert s["unscorable"] == ["CVE-2021-29425"] and s["standard"]["frozen"] == {"no": 32, "yes": 2}
    assert s["archived"] == {"scorable": 34, "n": 34, "passes": 2, "base_passes": 29, "only": 0, "base_only": 27}
    assert s["fit1"]["original"]["unscorable"] == s["standard"]["unscorable"] == 1           # before any prediction
    assert s["fit1"]["none"]["not_built"] == 34


def test_the_spot_check_sample_is_drawn_from_the_accepted_factorings(tmp_path):     # S6-SC-006
    from lwt.provenance import file_sha256
    paths = LwtPaths(repo=tmp_path, data=tmp_path / "data")
    kept = [k["cve"] for k in sc.select(paths)[0]]
    for i, cve in enumerate(kept[:8]):
        d = sc.folder(paths) / cve
        d.mkdir(parents=True)
        (d / "factoring.diff").write_text(f"diff {i}\n")
        (d / "factoring.json").write_text(json.dumps({"status": "accepted" if i < 7 else "rejected",
                                                      "diff": {"hash": file_sha256(d / "factoring.diff")}}))
    sc.diffs(paths, tmp_path / "out", 5, 7)
    md = (tmp_path / "out" / "scale_check_diffs.md").read_text()
    picked = [line[2:].split(":")[0] for line in md.splitlines() if line.startswith("- ")]
    assert len(set(picked)) == 5 and set(picked) <= set(kept[:7]) and "random.Random(7)" in md
    sc.diffs(paths, tmp_path / "again", 5, 7)
    assert (tmp_path / "again" / "scale_check_diffs.md").read_text() == md                # the seed reproduces it
