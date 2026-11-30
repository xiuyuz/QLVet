"""lwt.evaluate (Stage 7): the tables from recorded artifacts, offline (no model call, no CodeQL); the Stage 6 hook;
and lwt.evaluate_parity's number matching. Fixtures: tests/data/evaluate/ and files built in tmp_path."""

from __future__ import annotations

import csv
import json
import sqlite3
from pathlib import Path

import pytest
import yaml

from lwt import evaluate
from lwt.budget import Ledger
from lwt.config import REPO_ROOT, LwtPaths
from lwt.evaluate import TWIN, Inputs, Labels, balanced_accuracy, confusion
from test_extra_targets import main_study

FIXTURE = Path(__file__).parent / "data" / "evaluate"


def pred(prediction: str, label_cve: str = "vulnerable", label_strict: str = "vulnerable",
         status: str = "accepted") -> dict:
    return {"prediction": prediction, "label_cve": label_cve, "label_strict": label_strict, "label_status": status}


def inputs_at(tmp_path: Path, **kw) -> Inputs:
    """Inputs over an empty data root and an empty checkout, unless KW says otherwise."""
    repo = kw.pop("repo", tmp_path / "repo")
    (repo / "reports").mkdir(parents=True, exist_ok=True)
    return Inputs(LwtPaths(repo=repo, data=tmp_path / "data"), repo=repo, **kw)


# -- rule 8: errors and unscored labels --------------------------------------------------------------------------------

def test_errors_are_never_quiet_and_unscored_labels_never_count():
    rows = [pred("positive"), pred("error_or_no_artifact"),
            pred("negative", "target_negative", "target_negative"),
            pred("error_or_no_artifact", "target_negative", "target_negative"),
            pred("negative", "target_negative", "target_negative", status="pending"),
            pred("positive", status="not_loaded"), pred("negative", status="reference")]
    c = confusion(rows, "label_cve")
    assert c == {"tp": 1, "fn": 0, "fp": 0, "tn": 1, "errors_unsafe": 1, "errors_safe": 1, "not_scored": 3}
    assert balanced_accuracy(c) == 1.0                         # over the evaluated cases (scripts/variant_metrics.py)
    assert balanced_accuracy(c, end_to_end=True) == 0.5        # every error a failure (handoff §14)


def test_the_views_read_their_own_label():
    split = pred("positive", "target_negative", "vulnerable")   # e.g. T05: safe for the CVE, unsafe strictly
    assert confusion([split], "label_cve")["fp"] == 1
    assert confusion([split], "label_strict")["tp"] == 1
    assert confusion([split], "agreed")["not_scored"] == 1      # the labels disagree
    assert balanced_accuracy(confusion([split], "label_cve")) is None   # one class only


# -- label sources ---------------------------------------------------------------------------------------------------

def test_reference_and_probe_labels_follow_their_construction():
    v, f = evaluate.reference_label("CVE-2018-1002200", "vulnerable"), evaluate.reference_label("CVE-2018-1002200", "fixed")
    assert (v.label_cve, v.label_strict, v.status) == ("vulnerable", "vulnerable", "reference")
    assert (f.label_cve, f.label_strict) == ("target_negative", "vulnerable")    # the fix lets the sibling through
    other = evaluate.reference_label("CVE-2011-4367", "fixed")
    assert (other.label_cve, other.label_strict) == ("target_negative", "unknown")   # no spec: strict unknown
    assert evaluate.probe_label("FIX").label_cve == "target_negative"
    assert (evaluate.probe_label("VULN").label_cve, evaluate.probe_label("VULN").status) == ("vulnerable", "oracle")


def write_csv(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)


def label_row(cid: str, status: str, label_cve: str = "vulnerable", family: str = "T07") -> dict:
    return {"challenge_id": cid, "base": "fixed", "family": family, "escapes": "parent;sibling", "label_cve": label_cve,
            "label_strict": "vulnerable", "label_status": status, "positive": "True"}


def test_recorded_labels_prefer_an_accepted_row_and_list_disagreements(tmp_path):
    inputs = inputs_at(tmp_path)
    pa = inputs.reports / "protocol_a"
    write_csv(pa / "q-CVE-2018-1002200-a-20261112-000001.csv", [label_row("ZS-1", "pending"), label_row("ZS-2", "pending")])
    write_csv(pa / "q-CVE-2018-1002200-b-20261112-000002.csv",
              [label_row("ZS-1", "accepted"), label_row("ZS-2", "accepted", label_cve="target_negative")])
    labels = Labels(inputs)
    assert labels.get("CVE-2018-1002200", "ZS-1").status == "accepted"
    assert labels.get("CVE-2018-1002200", "ZS-9") == evaluate.UNKNOWN
    assert len(labels.conflicts) == 1 and "ZS-2" in labels.conflicts[0]


def test_twins_take_their_construction_rule_as_pending_and_the_label_files_win(tmp_path):
    inputs = inputs_at(tmp_path)
    for cve in ("CVE-2018-1002202", "CVE-2000-0001"):
        twins = inputs.paths.data / "data" / "challenges" / f"{cve}.twins.public.jsonl"
        twins.parent.mkdir(parents=True, exist_ok=True)
        twins.write_text(json.dumps({"challenge_id": "ZS-twin", "cve": cve}) + "\n")
    assert Labels(inputs).get("CVE-2000-0001", "ZS-twin") is TWIN                        # pending: never scored
    assert TWIN.status not in evaluate.SCORED_STATUSES
    accepted = Labels(inputs).get("CVE-2018-1002202", "ZS-twin")                           # D-071 accepted its set
    assert (accepted.label_cve, accepted.status, accepted.family) == ("vulnerable", "accepted", "one-edit twin")
    assert "D-071" in accepted.source
    private = tmp_path / "labels"
    write_csv(private / "CVE-2018-1002202.twins.labels.csv", [label_row("ZS-twin", "accepted", family="T08F")])
    lab = Labels(inputs_at(tmp_path, labels=private)).get("CVE-2018-1002202", "ZS-twin")
    assert (lab.status, lab.family) == ("accepted", "T08F")
    skipped = Labels(inputs_at(tmp_path, skip=frozenset({"CVE-2018-1002202"})))
    assert skipped.get("CVE-2018-1002202", "ZS-twin") == evaluate.UNKNOWN              # nothing of it is read


# -- subjects and usage: read, never rewritten ------------------------------------------------------------------------

def test_subject_rows_read_the_manifests_without_rewriting_them(tmp_path):
    paths = LwtPaths(repo=tmp_path, data=tmp_path / "data")
    manifests = paths.data / "data" / "subjects" / "manifests"
    manifests.mkdir(parents=True)
    for cve in ("CVE-2018-1002200", "CVE-2020-35460"):
        (manifests / f"{cve}.json").write_text(json.dumps({"cve": cve, "vulnerable_deps_status": "ok",
                                                           "vulnerable_db": "/nowhere/db"}))
    before = {p: p.read_bytes() for p in manifests.iterdir()}
    rows = evaluate.script("prepare_subject").subject_rows(paths, refresh=False, skip=frozenset({"CVE-2020-35460"}))
    assert [r["cve"] for r in rows] == ["CVE-2018-1002200"]
    assert {p: p.read_bytes() for p in manifests.iterdir()} == before


def test_the_subject_inventory_reads_only_the_studys_declared_subjects(tmp_path):
    """Amendment 5 (review EX-006): a manifest another checkout prepared under the shared data root, for a CVE outside
    configs/cohort.yaml, is neither listed nor opened, and the inputs list the cohort file; a checkout that declares no
    cohort reads every manifest, as before. A challenge manifest that merely exists is not listed either."""
    repo = tmp_path / "repo"
    paths = LwtPaths(repo=repo, data=tmp_path / "data")
    manifests = paths.data / "data" / "subjects" / "manifests"
    manifests.mkdir(parents=True)
    for cve in ("CVE-2018-1002200", "CVE-2099-0001"):
        (manifests / f"{cve}.json").write_text(json.dumps({"cve": cve}))
    inputs = Inputs(paths, repo=repo)
    assert [r["cve"] for r in evaluate.subjects(inputs)] == ["CVE-2018-1002200", "CVE-2099-0001"]
    (repo / "configs").mkdir(parents=True)
    (repo / "configs" / "cohort.yaml").write_text("subjects: [CVE-2018-1002200, CVE-2020-35460]\n")
    (repo / "configs" / "split.yaml").write_text("subjects: {}\n")
    rows, opened = evaluate.opened_by(evaluate.subjects, inputs)
    assert [r["cve"] for r in rows] == ["CVE-2018-1002200"]
    assert {p.name for p in opened if p.is_relative_to(manifests)} == {"CVE-2018-1002200.json"}
    other = paths.data / "data" / "challenges" / "CVE-2099-0002.public.jsonl"      # another checkout's challenges
    other.parent.mkdir(parents=True)
    other.write_text("")
    listed = evaluate.input_files(inputs, {"subjects": rows, "runs": [], "labels": Labels(inputs),
                                           "predictions": [{"cve": "CVE-2099-0002", "source": "reports/p.csv"}],
                                           "stage6": {"inputs": {"files": []}}})
    assert repo / "configs" / "cohort.yaml" in listed and manifests / "CVE-2099-0001.json" not in listed
    assert other not in listed                        # it exists, but the tables never read it


def test_the_ledger_is_read_as_of_an_instant_whatever_offset_names_it(tmp_path):
    """Amendment 5: --until is compared with the ledger's own UTC text. 17:45 in Singapore is 09:45 UTC, so a call that
    started at 17:36:56 SGT counts and one at 18:15:16 SGT does not; a time without an offset is UTC, as before."""
    assert evaluate.ledger_time("2026-11-23T17:45:00+08:00") == "2026-11-23T09:45:00.000+00:00"
    assert evaluate.ledger_time("2026-11-22T10:31:00") == "2026-11-22T10:31:00.000+00:00"
    path = tmp_path / "usage.sqlite3"
    Ledger(path).close()
    db = sqlite3.connect(path)
    for inv, stage, start in (("a", "label-builder", "2026-11-23T09:36:56.322+00:00"),
                              ("b", "stage6-target", "2026-11-23T10:15:16.150+00:00")):
        db.execute("INSERT INTO invocations (invocation_id, run_id, stage, provider, harness, harness_version, "
                   "billing_channel, role, requested_model, attempt, status, reserved_micro_usd, input_tokens, "
                   "started_at, ended_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                   (inv, "r", stage, "p", "claude-code", "1", "subscription", "w", "m", 1, "settled", 0, 10, start,
                    start))
    db.commit()
    table = evaluate.script("usage_table")
    until = evaluate.parse_args(["--until", "2026-11-23T17:45:00+08:00"])[1].until
    assert [r["stage"] for r in table.rows(table.connect(path), until)] == ["label-builder"]
    assert [r["stage"] for r in table.rows(table.connect(path), "2026-11-23T17:45:00+08:00")] == [
        "label-builder", "stage6-target"]                    # the same time compared as text, unconverted
    for exact in ("2026-11-23T09:36:56.322+00:00", "2026-11-23T17:36:56.322+08:00"):  # review S6-A5-002: a recorded
        assert [r["stage"] for r in table.rows(table.connect(path), evaluate.ledger_time(exact))] == [
            "label-builder"]                                 # start given back is included, to the millisecond
    assert table.rows(table.connect(path), evaluate.ledger_time("2026-11-23T09:36:56.321+00:00")) == []


def test_the_pilot_runs_are_the_committed_rows_never_a_later_run_in_the_shared_folder(tmp_path):
    """Review S6-A5-001: a later run on an existing cohort subject (D-075's extra targets) leaves a unit file in the
    shared run folder. The pilot's units take their runs from the committed pilot_units.jsonl, so that file is neither
    opened nor listed among the inputs; the pilot run's own unit file is listed."""
    repo = tmp_path / "repo"
    paths = LwtPaths(repo=repo, data=tmp_path / "data")
    inputs = Inputs(paths, repo=repo)
    unit = {"block": "b1", "cve": "CVE-2018-1002200", "condition": "M", "replicate": 1}
    (inputs.reports / "memory").mkdir(parents=True)
    (inputs.reports / "memory" / "pilot_schedule-b1.json").write_text(json.dumps({"units": [unit]}))
    pilot_run = "t-CVE-2018-1002200-m-1"
    (inputs.reports / "memory" / "pilot_units.jsonl").write_text(json.dumps({**unit, "run_id": pilot_run}) + "\n")
    paths.runs.mkdir(parents=True)
    later = paths.runs / "t-CVE-2018-1002200-claude-sonnet-5-5-20261123-181515.unit.json"
    for f, stage in ((paths.runs / f"{pilot_run}.unit.json", "stage5-pilot"), (later, "stage6-target")):
        f.write_text(json.dumps({**unit, "stage": stage, "run_id": f.name.removesuffix(".unit.json")}))
    units, opened = evaluate.opened_by(evaluate.pilot_units, inputs)
    assert [u["run_id"] for u in units] == [pilot_run] and not any(p.parent == paths.runs for p in opened)
    (repo / "configs").mkdir(parents=True)
    (repo / "configs" / "split.yaml").write_text("subjects: {}\n")
    listed = evaluate.input_files(inputs, {"subjects": [], "predictions": [], "labels": Labels(inputs),
                                           "runs": [{"run_id": pilot_run, "kind": "pilot_unit"}],
                                           "stage6": {"inputs": {"files": []}}})
    assert paths.runs / f"{pilot_run}.unit.json" in listed and later not in listed


def test_usage_rows_give_the_ledger_as_it_stood(tmp_path):
    path = tmp_path / "usage.sqlite3"
    Ledger(path).close()                                      # the schema
    db = sqlite3.connect(path)
    rows = [("a", "stage1", "settled", 10, "2026-11-22T10:00:00", "2026-11-22T10:05:00"),
            ("b", "stage1", "settled", 20, "2026-11-22T10:10:00", "2026-11-22T10:40:00"),   # ends after the cut
            ("c", "stage1", "unresolved", None, "2026-11-22T10:20:00", "2026-11-22T10:21:00"),
            ("d", "stage2", "settled", 5, "2026-11-22T11:00:00", "2026-11-22T11:01:00")]    # starts after it
    for inv, stage, status, tokens, start, end in rows:
        db.execute("INSERT INTO invocations (invocation_id, run_id, stage, provider, harness, harness_version, "
                   "billing_channel, role, requested_model, attempt, status, reserved_micro_usd, input_tokens, "
                   "started_at, ended_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                   (inv, "r", stage, "p", "claude-code", "1", "subscription", "w", "m", 1, status, 0, tokens, start, end))
    db.commit()
    table = evaluate.script("usage_table")
    now = table.rows(table.connect(path))
    assert [(r["stage"], r["calls"], r["settled"], r["unresolved"], r["tokens"]) for r in now] == [
        ("stage1", 3, 2, 1, 30), ("stage2", 1, 1, 0, 5)]
    then = table.rows(table.connect(path), "2026-11-22T10:30:00")
    assert [(r["stage"], r["calls"], r["settled"], r["unresolved"], r["reserved"], r["tokens"]) for r in then] == [
        ("stage1", 3, 1, 1, 1, 10)]
    with pytest.raises(sqlite3.OperationalError):            # the evaluator's connection cannot write
        table.connect(path).execute("DELETE FROM invocations")


# -- the Stage 6 hook ------------------------------------------------------------------------------------------------

def test_the_stage6_hook_ingests_decisions_and_declared_predictions(tmp_path):
    inputs = inputs_at(tmp_path, stage6=(FIXTURE / "stage6",))
    runs, preds, out = evaluate.stage6(inputs, Labels(inputs))
    assert [(r["run_id"], r["terminal_status"]) for r in runs] == [
        ("stage6/zip4j fixture/draw-1", "scored"), ("stage6/zip4j fixture/draw-2", "no record")]
    assert "the scorer's decision" in runs[0]["outcome"] and "repairs: ZS-anchor/ZS-twin" in runs[0]["outcome"]
    # draw 1 keeps only what its record declares (the learned arm with its own query); draw 2 has no record: all
    assert sorted((p["run_id"][-6:], p["evaluation"], p["case_id"], p["prediction"], p["error_kind"]) for p in preds) == [
        ("draw-1", "learned", "ZS-twin", "error_or_no_artifact", "query_timeout"),
        ("draw-1", "learned", "reference-vulnerable", "positive", ""),
        ("draw-2", "original", "ZS-anchor", "negative", "")]
    assert next(p for p in preds if p["evaluation"] == "original")["with_sink"] == "positive"
    assert out["ingested"] and out["targets"][0]["scorer"]["draws"]["1"]["repairs"] == ["ZS-anchor/ZS-twin"]
    assert out["targets"][0]["accepted_only"]["draws"]["1"]["repairs"] == []   # no accepted pair: nothing repaired
    assert out["targets"][0]["provisional"]                                     # the two differ
    assert (out["folders"][0]["prediction_records"], out["folders"][0]["predictions_selected"]) == (5, 3)


def test_without_stage6_nothing_is_ingested(tmp_path):
    inputs = inputs_at(tmp_path)
    assert evaluate.stage6(inputs, Labels(inputs)) == ([], [], {"ingested": False, "folders": [], "targets": [],
                                                              "export": [], "inputs": {"files": [], "trees": [],
                                                                                       "generated": []}})


def test_the_stage6_hook_on_the_scorers_development_check(data_root, tmp_path):
    folder = data_root / "data" / "stage6-devcheck"
    if not (folder / "decisions.json").exists():
        pytest.skip("the scorer's development check output is not on this machine")
    inputs = Inputs(LwtPaths(repo=REPO_ROOT, data=data_root), stage6=(folder,))
    labels = Labels(inputs)
    runs, preds, out = evaluate.stage6(inputs, labels)
    decisions = json.loads((folder / "decisions.json").read_text())
    records = [json.loads(line) for p in sorted(folder.glob("*.jsonl")) for line in p.read_text().splitlines() if line]
    from lwt.stage6_records import is_draw_record
    draws = {(r["target"], r["draw"]): r for r in records if is_draw_record(r)}
    assert len(runs) == 2 * len(decisions)
    for r in runs:
        target, n = r["run_id"].removeprefix("stage6/").rsplit("/draw-", 1)
        evaluated = any(p["run_id"] == r["run_id"] for p in preds)
        assert r["terminal_status"] == (draws.get((target, int(n))) or {}).get(
            "status", "no record" if evaluated else "not run")
    from lwt.stage6_scoring import declared
    kept = [r for r in records if "case" in r and ((d := draws.get((r["target"], r["draw"]))) is None
                                                    or declared(d, r))]
    assert len(preds) == len(kept)                    # these records are unique and current: the scorer keeps all
    assert [t["scorer"]["success"] for t in out["targets"]] == [d["success"] for d in decisions]
    assert all(t["development"] and t["provisional"] for t in out["targets"])   # development subjects
    twins = [p for p in preds if p["case_kind"] == "twin"]               # the development twins: accepted (D-071)
    assert twins and all(p["label_status"] == "accepted" and "D-071" in p["label_source"] for p in twins)
    counted = [p for p in twins if "label_cve" in p["scorer_views"].split()]
    assert confusion(twins, "label_cve")["not_scored"] == len(twins) - len(counted)   # scored where the scorer counts


# -- Protocol A under the label views (from the committed Protocol A outputs) -----------------------------------------

def test_label_views_reproduce_the_published_variant_test(tmp_path):
    """The replication's 8 queries on the agreed labels: 36 of 48 false alarms, 15 of 72 misses, 0.52
    (reports/protocol_a/replication_queries.md); the calibration's 8 (the Haiku pair once): 0.56."""
    inputs = Inputs(LwtPaths(repo=REPO_ROOT, data=tmp_path / "data"))
    labels = Labels(inputs)
    t = {"labels": labels, "predictions": evaluate.protocol_a(inputs, labels), "stage6": {"targets": []}}
    views = evaluate.label_views(inputs, t)
    rep = views["groups"]["replication"]["pooled"]
    assert views["groups"]["replication"]["pooled"]["queries"] == 8
    assert (rep["agreed"]["fp"], rep["agreed"]["fp"] + rep["agreed"]["tn"]) == (36, 48)
    assert (rep["agreed"]["fn"], rep["agreed"]["tp"] + rep["agreed"]["fn"]) == (15, 72)
    assert round(rep["agreed"]["balanced_accuracy"], 2) == 0.52
    assert round(views["groups"]["calibration"]["pooled"]["agreed"]["balanced_accuracy"], 2) == 0.56
    assert rep["label_cve"]["not_scored"] == 0                  # every variant label of these subjects is accepted
    assert "label_cve" in evaluate.label_views_md(views, inputs)


# -- parity: numbers in text -----------------------------------------------------------------------------------------

def test_quantities_leave_identifiers_out():
    from lwt.evaluate_parity import quantities
    assert quantities("**Sonnet 5.5** 34 of 40 and gpt-6.1-sol 35 of 40 (D-040; CVE-2018-1002200), 13 Nov 06:21–11:28") \
        == ["34", "40", "35", "40"]
    assert quantities("| stage1-smoke | claude-code | claude-haiku-5-5 | 1 | 1 | 0 | 3,631 | subscription |") \
        == ["1", "1", "0", "3631"]
    assert quantities("Haiku 3/3, Sonnet 2/2; CWE-22; in its 10th iteration; 53.4% at `x-12`") \
        == ["3", "3", "2", "2", "10", "53.4%"]


def test_generated_reports_are_compared_number_by_number():
    from lwt.evaluate_parity import compare_text
    rows = compare_text("r.md", "head\na 1 b 2\nc 3\nlost 9\n", "head\na 1 b 2\nc 4\n", "gen",
                        lambda i, line: "private" if line.startswith("lost") else None)
    assert [(r.line, r.status, r.published, r.regenerated) for r in rows] == [
        (2, "match", "1, 2", "1, 2"), (3, "MISMATCH", "3", "4"), (4, "not checked", "9", "")]


def test_hand_written_reports_are_checked_on_joined_lines():
    from lwt.evaluate_parity import Claim, NotChecked, check_handwritten
    text = "- **Pilot:** 54 units, all with\n  terminal records; 4 offers; 2 skipped.\n\nOther 7 things.\n"
    rows = check_handwritten("r.md", text, [Claim("r.md", "{units} units, all with terminal records; {offers} offers; "
                                                  "{skipped} skipped", {"units": 54, "offers": 5,
                                                                        "skipped": NotChecked("held out")}, "src")])
    assert [(r.line, r.published, r.status) for r in rows] == [
        (1, "54", "match"), (1, "4", "MISMATCH"), (1, "2", "not checked"), (4, "7", "not checked")]


# -- end to end on the recorded artifacts ----------------------------------------------------------------------------

def test_the_evaluator_is_deterministic_on_the_recorded_artifacts(data_root, tmp_path):
    if not (data_root / "runs").is_dir() or not (data_root / "ledger" / "usage.sqlite3").exists():
        pytest.skip("no recorded artifacts on this machine")
    split = main_study(yaml.safe_load((REPO_ROOT / "configs" / "split.yaml").read_text())["subjects"])   # D-075
    holdout = frozenset(c for c, s in split.items() if s["role"].endswith("holdout"))   # their data is not read
    inputs = Inputs(LwtPaths(repo=REPO_ROOT, data=data_root), skip=holdout, until="2026-11-22T10:31:00")
    first, second = evaluate.tables(inputs), evaluate.tables(inputs)
    a, b = evaluate.write(first, tmp_path / "a"), evaluate.write(second, tmp_path / "b")
    assert [p.read_bytes() for p in a] == [p.read_bytes() for p in b]
    assert not any(r["cve"] in holdout for r in [*first["runs"], *first["predictions"], *first["subjects"]])
    summary = first["summary"]
    assert summary["replication"]["models"]["claude-sonnet-4-5-20250929"]["accepted"] == 29
    assert summary["stage5"]["pilot_units"] == {"completed": 53, "error": 1}
    usage = {(u["stage"], u["model"]): u for u in first["usage"]}
    assert usage[("stage6-contrast", "claude-sonnet-5-5")]["calls"] == 2       # the ledger as STATUS.md's table has it


# -- review round 1 -----------------------------------------------------------------------------------------------------

def test_the_release_counts_only_the_selected_protocol_a_queries(tmp_path):     # review S7-001
    inputs = Inputs(LwtPaths(repo=REPO_ROOT, data=tmp_path / "data"))
    runs = [p.stem for p in (REPO_ROOT / "reports" / "protocol_a").glob("*.csv")]
    groups, excluded = evaluate.protocol_a_cohorts(inputs, runs)
    assert (len(groups["replication"]), len(groups["calibration"])) == (8, 8)
    assert sorted(excluded) == ["q-CVE-2018-1002200-claude-sonnet-5-5-20261112-011423",
                                "q-CVE-2018-1002200-gpt-6.1-sol-20261112-024624",
                                "q-CVE-2018-1002202-gpt-6.1-sol-20261112-030016", "smoke-adapter-haiku-2"]
    assert "Web access" in excluded["q-CVE-2018-1002200-gpt-6.1-sol-20261112-024624"]
    assert "count once" in excluded["smoke-adapter-haiku-2"]


def test_unknown_repairs_and_silencing_are_never_shown_as_none():     # review S7-003
    undecided = {"success": None, "items": {"1": None, "2": None, "3": None}, "repairs": [],
                 "possible_repairs": ["A/B"], "silenced": {"method": [], "operation": []},
                 "unsure_silenced": {"method": ["ZS-1"], "operation": []}}
    text = evaluate.draw_outcome(undecided)
    assert "repairs: none confirmed; possible: A/B" in text
    assert "silenced at the method level: none confirmed; unevaluated: ZS-1" in text
    assert "silenced at the operation: none" in text and "success undecided" in text
    assert evaluate.draw_state(None, 0) == "not run" and evaluate.draw_state(None, 3) == "no record"
    assert evaluate.draw_state({"status": "scored"}, 0) == "scored"


def test_subjects_csv_is_the_inventory_the_summary_describes(tmp_path):     # review S7-004
    paths = LwtPaths(repo=tmp_path / "repo", data=tmp_path / "data")
    manifests = paths.data / "data" / "subjects" / "manifests"
    manifests.mkdir(parents=True)
    (manifests / "CVE-2018-1002200.json").write_text(json.dumps({"cve": "CVE-2018-1002200"}))
    out = tmp_path / "out"
    out.mkdir()
    (out / "subjects.csv").write_text("cve\nCVE-1\nCVE-2\nCVE-3\n")          # what the folder held before
    rows = evaluate.subjects(Inputs(paths, repo=paths.repo))
    evaluate.script("prepare_subject").write_subjects_csv(rows, out / "subjects.csv")
    assert [r["cve"] for r in csv.DictReader((out / "subjects.csv").open())] == ["CVE-2018-1002200"]
    rt = evaluate.script("replication_table")
    _, _, no_deps = rt.load(repo=REPO_ROOT, subjects=[{"cve": "CVE-X", "vulnerable_deps_status": "failed",
                                                       "fixed_deps_status": "ok"}])
    assert no_deps == {"CVE-X"}                       # from the inventory given, not from reports/subjects.csv


def test_a_claim_binds_each_published_value_to_its_category():     # review S7-005
    from lwt.evaluate_parity import Claim, check_handwritten
    claim = Claim("r.md", "Per CVE: both succeed on {both}, only the paper on {paper}, only ours on {ours}, neither on "
                  "{neither}.", {"both": 23, "paper": 3, "ours": 6, "neither": 8}, "src")
    right = "- Per CVE: both succeed on 23, only the paper on 3, only ours on 6, neither on 8.\n"
    swapped = "- Per CVE: both succeed on 23, only the paper on 6, only ours on 3, neither on 8.\n"
    assert {r.status for r in check_handwritten("r.md", right, [claim])} == {"match"}
    rows = check_handwritten("r.md", swapped, [claim])
    assert sorted((r.published, r.regenerated, r.status) for r in rows if r.status == "MISMATCH") == [
        ("3", "6", "MISMATCH"), ("6", "3", "MISMATCH")]
    gone = check_handwritten("r.md", "- Nothing here.\n", [claim])
    assert [r.note for r in gone] == ["the claim's wording is not in the report"]


def test_generated_reports_are_compared_both_ways_and_whole_line():     # review S7-011
    from lwt.evaluate_parity import compare_text
    regenerated = "| CVE | Paper |\n| A | yes |\n| B | no |\n| Pooled | 36 of 48 |\n"
    without_pooled = "| CVE | Paper |\n| A | yes |\n| B | no |\n"
    flipped = "| CVE | Paper |\n| A | no |\n| B | no |\n| Pooled | 36 of 48 |\n"
    missing = compare_text("r.md", without_pooled, regenerated, "gen")
    assert [(r.status, r.note) for r in missing if r.status == "MISMATCH"] == [
        ("MISMATCH", "a regenerated line missing from the published report")]
    changed = compare_text("r.md", flipped, regenerated, "gen")
    assert [(r.line, r.status) for r in changed if r.status == "MISMATCH"] == [(2, "MISMATCH")]


def test_usage_parity_reads_the_time_of_the_tables_heading(tmp_path):     # review S7-006
    from lwt.evaluate_parity import Facts, usage_rows
    data = tmp_path / "data"
    (data / "ledger").mkdir(parents=True)
    Ledger(data / "ledger" / "usage.sqlite3").close()
    db = sqlite3.connect(data / "ledger" / "usage.sqlite3")
    for inv, start in (("a", "2026-11-22T13:50:00"), ("b", "2026-11-22T13:58:00")):     # 21:50 and 21:58 SGT
        db.execute("INSERT INTO invocations (invocation_id, run_id, stage, provider, harness, harness_version, "
                   "billing_channel, role, requested_model, attempt, status, reserved_micro_usd, input_tokens, "
                   "started_at, ended_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                   (inv, "r", "s1", "p", "claude-code", "1", "subscription", "w", "m", 1, "settled", 0, 10, start, start))
    db.commit()
    f = Facts(Inputs(LwtPaths(repo=tmp_path, data=data), repo=tmp_path), {})
    status = ("As of 2026-11-22 22:00.\n\n## Recorded model calls (generated by `scripts/usage_table.py` from the ledger,"
              " 22 Nov {at})\n\n| Stage | CLI | Model | Calls | Settled | Unresolved | Tokens (settled) | Channel |\n"
              "|---|---|---|---|---|---|---|---|\n| s1 | claude-code | m | 1 | 1 | 0 | 10 | subscription |\n")
    assert {r.status for r in usage_rows(f, status.replace("{at}", "21:54"))} == {"match"}
    late = usage_rows(f, status.replace("{at}", "22:00"))           # the second call is in the ledger by then
    assert [(r.published, r.regenerated) for r in late if r.status == "MISMATCH"] == [("1, 1, 10", "2, 2, 20")]


def test_unread_subjects_leave_a_claim_over_all_of_them_unchecked(tmp_path):     # reviews S7-007, S7-008
    from lwt.evaluate_parity import Facts, NotChecked, partial_path, shared_s
    inputs = Inputs(LwtPaths(repo=REPO_ROOT, data=tmp_path / "data"),
                    skip=frozenset({"CVE-2020-35460", "CVE-2022-26049", "CVE-2022-22932"}))
    f = Facts(inputs, {"labels": Labels(inputs)})
    f.split = main_study(f.split)                                    # the main study's claim (D-075)
    ids = {r["cve"] for r in csv.DictReader((REPO_ROOT / "reports" / "condition_s.csv").open())}
    shared = shared_s(f, ids)
    assert isinstance(shared["value"], NotChecked) and shared["detail"].startswith("6 of 6 compared are equal, 2 skipped")
    baseline = partial_path(f)
    assert (baseline["cases"], baseline["accepted_fp"]) == (13, 11)       # coverage apart from correctness
    assert "2 with status reference" in baseline["detail"]


def test_the_extraction_comparison_is_exported_as_named_evaluations(tmp_path):     # review S7-009
    inputs = inputs_at(tmp_path)
    run = "x-CVE-2018-1002200-claude-sonnet-5-5-20261112-062957"
    (inputs.reports / "components").mkdir(parents=True)
    (inputs.reports / "components" / "README.md").write_text(f"## `{run}`\n")
    (inputs.paths.runs / run).mkdir(parents=True)
    (inputs.paths.runs / run / "extract_summary.json").write_text(json.dumps({
        "accepted": True, "component": "/x/ContainmentGuard.qll", "changed": [],
        "original": {"reference-vulnerable": True, "reference-fixed": False},
        "integrated": {"reference-vulnerable": True, "reference-fixed": None}}))
    runs, preds = evaluate.stage4(inputs, Labels(inputs))
    assert [(r["run_id"], r["outcome"]) for r in runs] == [(run, "ContainmentGuard.qll")]
    assert sorted((p["evaluation"], p["case_id"], p["prediction"]) for p in preds) == [
        ("integrated", "reference-fixed", "error_or_no_artifact"), ("integrated", "reference-vulnerable", "positive"),
        ("original", "reference-fixed", "negative"), ("original", "reference-vulnerable", "positive")]


# -- review round 2 -----------------------------------------------------------------------------------------------------

def test_the_exported_selection_alone_reproduces_the_stage6_decisions(tmp_path):     # review S7-014
    inputs = inputs_at(tmp_path, stage6=(FIXTURE / "stage6",))
    labels = Labels(inputs)
    runs, preds, out = evaluate.stage6(inputs, labels)
    export = json.loads(evaluate.selection_json(inputs, {"stage6": out}))         # stage6_selection.json, as written
    replay = evaluate.stage6_replay(export, [], [])
    assert replay["predictions"] == len(preds) == 3
    assert replay["decisions"][f"{inputs.rel(FIXTURE / 'stage6')}/zip4j fixture"] == out["targets"][0]["accepted_only"]
    assert FIXTURE / "stage6" / "records.jsonl" in out["inputs"]["files"]            # what ingestion read is declared


def stage6_tables() -> dict:
    """A development target T's draw and a held-out target H's two draws, the first of which may not count."""
    draw = {"kind": "draw", "stage": "stage6 (data/dev)", "terminal_status": "scored"}
    runs = [draw | {"run_id": "stage6/T/draw-1", "excluded": "development replay (data/dev): stand-ins"},
            draw | {"run_id": "stage6/H/draw-1", "terminal_status": "fallback",
                    "excluded": "the draw may not count (fallback; ...)"},
            draw | {"run_id": "stage6/H/draw-2", "excluded": ""}]
    row = {**pred("positive"), "evaluation": "learned", "cve": "CVE-2000-0001", "case_id": "c1", "case_kind": "final",
           "family": "T01", "base": "fixed", "scorer_views": "label_cve label_strict agreed"}
    preds = [row | {"run_id": r["run_id"], "excluded": r["excluded"]} for r in runs]
    targets = [{"folder": "data/dev", "target": "T", "development": True},
               {"folder": "data/dev", "target": "H", "development": False}]
    return {"runs": runs, "predictions": preds, "stage6": {"ingested": False, "targets": targets},
            "label_views": {"groups": {}}}


def test_development_replays_never_enter_a_release_accuracy():     # reviews S7-015, S7-018
    t = stage6_tables()
    acc = evaluate.stage6_accuracy(t)
    assert acc["development_replays"]["development replay (data/dev) | learned"]["label_cve"]["tp"] == 1
    assert acc["held_out"]["learned"]["label_cve"]["tp"] == 1        # the held-out draw that may count, alone
    t["predictions"][2]["scorer_views"] = "label_strict"            # the scorer leaves the case out of label_cve
    acc = evaluate.stage6_accuracy(t)
    assert acc["held_out"]["learned"]["label_cve"]["tp"] == 0 and acc["held_out"]["learned"]["label_strict"]["tp"] == 1
    t["predictions"] = t["predictions"][:2]
    assert evaluate.stage6_accuracy(t)["held_out"] == "unavailable (no eligible draws yet)"


def test_case_columns_carry_the_targets_cohort_and_an_excluded_draws_status(tmp_path):     # review S7-015
    text = evaluate.cases_md(inputs_at(tmp_path), stage6_tables())
    header = next(line for line in text.splitlines() if line.startswith("| Case |"))
    assert header.endswith("| Stage 6 learned | Stage 6 learned (development replay) | "
                           "Stage 6 learned (draw fallback: not counted) |")


def test_stage6_rows_carry_the_scorers_case_eligibility(tmp_path):     # review S7-018
    inputs = inputs_at(tmp_path, stage6=(FIXTURE / "stage6",))
    _, preds, out = evaluate.stage6(inputs, Labels(inputs))
    assert preds and all(p["scorer_views"] == "none" or set(p["scorer_views"].split()) <= set(evaluate.VIEWS)
                         for p in preds)
    other = evaluate.prediction_row(inputs, Labels(inputs), run_id="r", evaluation="protocol A", cve="CVE-2000-0001",
                                    case_id="c", positive=True, source="s")
    assert other["scorer_views"] == "" and evaluate.scored(other, "label_cve") is None      # not loaded: unscored
    none = {**pred("positive"), "scorer_views": "none"}
    assert evaluate.scored(none, "label_cve") is None and evaluate.scored(pred("positive"), "label_cve") == "unsafe"


def test_a_held_out_draw_that_may_not_count_is_excluded(tmp_path):     # review S7-015
    inputs = inputs_at(tmp_path, stage6=(FIXTURE / "stage6",))
    runs, preds, _ = evaluate.stage6(inputs, Labels(inputs))
    states = {r["run_id"]: (r["terminal_status"], r["excluded"]) for r in runs}
    for p in preds:
        status, excluded = states[p["run_id"]]
        assert p["excluded"] == excluded and (bool(excluded) == (status not in ("scored", "rejected_synthesis")))


def test_a_comparison_never_made_reads_not_evaluated():     # review S7-003 (round 2)
    text = evaluate.draw_outcome({"success": None, "items": {"1": None}})
    assert "repairs: not evaluated" in text and "silenced at the method level: not evaluated" in text
    evaluated = evaluate.draw_outcome({"repairs": [], "possible_repairs": [], "silenced": {"method": [], "operation": []},
                                       "unsure_silenced": {"method": [], "operation": []}})
    assert "repairs: none" in evaluated and "silenced at the operation: none" in evaluated


def test_an_absent_published_inventory_is_unchecked_not_a_crash(tmp_path):     # review S7-004 (round 2)
    from lwt.evaluate_parity import Facts, subjects_rows
    inputs = inputs_at(tmp_path)
    rows = subjects_rows(Facts(inputs, {"subjects": []}))
    assert [(r.status, r.note) for r in rows] == [("not checked", "no reports/subjects.csv to compare the regenerated "
                                                                  "inventory with")]


def test_the_twin_hint_names_the_folders_given():     # review S7-017
    views = {"groups": {"calibration": {"queries": {}, "left_out": [], "subjects": {}, "pooled": evaluate.summed([])}},
             "pending_without_predictions": [], "stage6_folders": [{"folder": "data/dev"}]}
    given = evaluate.label_views_md(views, None)
    assert "hold no prediction of these queries" in given and "pass --stage6" not in given
    views["stage6_folders"] = []
    assert "pass --stage6" in evaluate.label_views_md(views, None)


def test_a_skipped_replication_subject_leaves_the_model_counts(data_root, tmp_path):     # review S7-016
    if not (data_root / "runs").is_dir():
        pytest.skip("no recorded artifacts on this machine")
    split = main_study(yaml.safe_load((REPO_ROOT / "configs" / "split.yaml").read_text())["subjects"])   # D-075
    skip = frozenset(c for c, s in split.items() if s["role"].endswith("holdout")) | {"CVE-2018-1002202"}
    t = evaluate.tables(Inputs(LwtPaths(repo=REPO_ROOT, data=data_root), skip=skip, until="2026-11-22T10:31:00"))
    models = t["summary"]["replication"]["models"]
    assert t["summary"]["replication"]["paper"]["of"] == 39 and t["summary"]["replication"]["benchmark_cves"] == 40
    assert all(m["runs"] == 39 and "CVE-2018-1002202" not in m["accepted_cves"] for m in models.values() if m)


def test_the_exported_selection_names_the_data_root_as_the_manifest_does(tmp_path):     # review S7-014
    inputs = inputs_at(tmp_path)
    text = evaluate.selection_json(inputs, {"stage6": {"export": [{"source": str(inputs.paths.data / "data" / "x")}]}})
    assert json.loads(text) == [{"source": "$LWT_DATA_ROOT/data/x"}]


def test_ingestion_and_the_manifest_share_one_list_of_report_csvs(tmp_path):     # review S7-012
    inputs = inputs_at(tmp_path, skip=frozenset({"CVE-2000-0002"}))
    (inputs.reports / "protocol_a").mkdir()
    (inputs.reports / "calibration").mkdir()
    for name in ("q-CVE-2000-0001-m-1", "q-CVE-2000-0002-m-1", "smoke-1", "smoke-2"):
        (inputs.reports / "protocol_a" / f"{name}.csv").write_text("challenge_id,positive\n")
    (inputs.reports / "calibration" / "qlcoder_runs.jsonl").write_text(
        "".join(json.dumps({"run_id": f"smoke-{n}", "cve": f"CVE-2000-000{n}"}) + "\n" for n in (1, 2)))
    assert [(p.stem, cve) for p, cve in evaluate.report_csvs(inputs, "protocol_a")] == [
        ("q-CVE-2000-0001-m-1", "CVE-2000-0001"), ("smoke-1", "CVE-2000-0001")]


def test_unit_files_leave_out_a_skipped_subject(tmp_path):     # review S7-014: the manifest lists what started() reads
    from lwt.memory_run import unit_files
    paths = LwtPaths(repo=tmp_path, data=tmp_path / "data")
    paths.runs.mkdir(parents=True)
    for run in ("t-CVE-2000-0001-m-1", "t-CVE-2000-0002-m-1"):
        (paths.runs / f"{run}.unit.json").write_text("{}")
    assert [f.name for f in unit_files(paths, frozenset({"CVE-2000-0002"}))] == ["t-CVE-2000-0001-m-1.unit.json"]


def test_opened_by_records_the_files_read(tmp_path):
    a = tmp_path / "a"
    a.write_text("x")
    assert evaluate.opened_by(Path.read_text, a) == ("x", {a.resolve()})


def test_the_manifest_is_what_the_tables_open(data_root):     # reviews S7-012, S7-014, with the reviewer's probe
    if not (data_root / "runs").is_dir():
        pytest.skip("no recorded artifacts on this machine")
    from lwt.evaluate_parity import Facts, manifest_rows
    split = main_study(yaml.safe_load((REPO_ROOT / "configs" / "split.yaml").read_text())["subjects"])   # D-075
    skip = frozenset(c for c, s in split.items() if s["role"].endswith("holdout")) | {"CVE-2018-1002202"}
    devcheck = data_root / "data" / "stage6-devcheck"
    inputs = Inputs(LwtPaths(repo=REPO_ROOT, data=data_root), skip=skip, until="2026-11-22T10:31:00",
                    stage6=(devcheck,) if devcheck.is_dir() else ())
    t = evaluate.tables(inputs)
    rows = manifest_rows(Facts(inputs, t))
    assert [(r.text, r.status) for r in rows[1:]] == [("files opened that the manifest does not list", "match"),
                                                      ("files the manifest lists that were not opened", "match")]
    assert not any("CVE-2018-1002202" in str(p) for p in evaluate.input_files(inputs, t))


def test_the_replay_reads_the_pair_labels_from_the_export(data_root):     # review S7-019
    devcheck = data_root / "data" / "stage6-devcheck"
    if not devcheck.is_dir():
        pytest.skip("no Stage 6 development check on this machine")
    split = yaml.safe_load((REPO_ROOT / "configs" / "split.yaml").read_text())["subjects"]
    skip = frozenset(c for c, s in split.items() if s["role"].endswith("holdout"))
    inputs = Inputs(LwtPaths(repo=REPO_ROOT, data=data_root), skip=skip, until="2026-11-22T10:31:00", stage6=(devcheck,))
    t = evaluate.tables(inputs)
    views = t["label_views"]["groups"]["replication"]
    cohort = list(views["queries"])
    anchors = [p for p in t["predictions"] if p["evaluation"] == "protocol A" and p["run_id"] in cohort]
    export = json.loads(t["selection_json"])
    assert evaluate.stage6_replay(export, anchors, cohort)["pairs"] == views["pooled"]["pairs"]
    twin = next(v for e in export for v in e["variants"] if v["case_id"] in e["twins"])
    twin["label_cve"] = "target_negative"                            # an edited export no longer reproduces the views
    assert evaluate.stage6_replay(export, anchors, cohort)["pairs"] != views["pooled"]["pairs"]


def test_parity_reads_nothing_of_a_skipped_subject(data_root):     # review S7-012, with the reviewer's probe
    if not (data_root / "runs").is_dir():
        pytest.skip("no recorded artifacts on this machine")
    from lwt.evaluate_parity import parity
    split = main_study(yaml.safe_load((REPO_ROOT / "configs" / "split.yaml").read_text())["subjects"])   # D-075
    skip = frozenset(c for c, s in split.items() if s["role"].endswith("holdout")) | {"CVE-2018-1002202"}
    devcheck = data_root / "data" / "stage6-devcheck"
    inputs = Inputs(LwtPaths(repo=REPO_ROOT, data=data_root), skip=skip, until="2026-11-22T10:31:00",
                    stage6=(devcheck,) if devcheck.is_dir() else ())
    t = evaluate.tables(inputs)
    text, opened = evaluate.opened_by(parity, inputs, t)
    assert not [p for p in opened if "CVE-2018-1002202" in str(p)]
    totals = next(line for line in text.splitlines() if line.startswith("| All |")).split("|")
    assert totals[4].strip() == "0"                                  # no mismatch: what needs zip4j is not checked
    assert "needs a skipped subject (CVE-2018-1002202)" in text


def test_a_registry_specification_is_an_input(tmp_path):     # review S7-014
    import runpy
    from types import SimpleNamespace

    from lwt.evaluate_parity import module_files
    inputs = inputs_at(tmp_path, labels=tmp_path / "labels")
    into = {"files": [], "trees": []}
    target = SimpleNamespace(cve="CVE-2099-0001", checks=[], variants=[], draws={})
    evaluate.selection_inputs(inputs, [target], [], None, into)
    spec = tmp_path / "labels" / "specs" / "CVE-2099-0001.py"
    assert spec in into["files"]
    spec.parent.mkdir(parents=True)
    spec.write_text("SPEC = None\n")
    _, opened = evaluate.opened_by(runpy.run_path, str(spec))
    assert spec.resolve() in opened and spec.resolve() not in module_files()     # the audit keeps its open event


def test_the_manifest_audit_ignores_generated_files_and_finds_inputs_anywhere(tmp_path):     # review S7-020
    from lwt.evaluate_parity import manifest_gaps
    root, outside, generated = tmp_path / "root", tmp_path / "stage6", tmp_path / "root" / "tmp" / "labels"
    opened = {root / "a", generated, generated / "CVE-1.labels.csv", outside / "records.jsonl"}
    declared = {root / "a", outside / "records.jsonl"}
    assert manifest_gaps(opened, declared, [], [root], [generated]) == ([], [])
    assert manifest_gaps(opened - {outside / "records.jsonl"}, declared, [], [root], [generated]) == (
        [], [outside / "records.jsonl"])
    assert manifest_gaps(opened | {root / "b"}, declared, [], [root], [generated]) == ([root / "b"], [])


# -- the Stage 6 bundle (review S6-PL-002) -------------------------------------------------------------------------------

def test_the_runners_bundles_replay(data_root, tmp_path, monkeypatch):
    """The bundles the runner and the scorer wrote for the two dry runs (docs/STAGE6_RUNBOOK.md). zip4j's draw records
    and 216 predictions, decided again by the scorer's own report on this evaluator's labels (its development twins
    accepted by D-071), replay strictly: the fallback's success and end to end stay false, and the decisions are the
    bundle's own, refreshed after D-071. zt-zip's bundle, with no predictions and its target unavailable (no
    specification), replays as recorded. The earlier split layout, schedule root or scoring folder alone, is refused."""
    from lwt import stage6_scoring
    root = data_root / "data" / "stage6"
    if not (root / "dryrun-integrated-zip4j" / "export" / "decisions.json").is_file():
        pytest.skip("no Stage 6 dry-run bundles on this machine")
    split = yaml.safe_load((REPO_ROOT / "configs" / "split.yaml").read_text())["subjects"]
    skip = frozenset(c for c, s in split.items() if s["role"].endswith("holdout"))

    def inputs(folder: Path) -> Inputs:
        return Inputs(LwtPaths(repo=REPO_ROOT, data=data_root), skip=skip, stage6=(folder,))
    export, bundle, registry = root / "dryrun-integrated-zip4j" / "export", tmp_path / "bundle", tmp_path / "registry"
    bundle.mkdir()
    registry.mkdir()
    for name in ("draws.jsonl", "targets.json", "predictions.jsonl"):
        (bundle / name).write_bytes((export / name).read_bytes())
    recorded = json.loads((export / "decisions.json").read_text())
    evaluate.scorer_label_folder(inputs(bundle), Labels(inputs(bundle)), ["CVE-2018-1002202"], recorded, registry)
    monkeypatch.setattr(LwtPaths, "private_evaluation", property(lambda self: registry))     # the scorer's labels
    stage6_scoring.main(["report", str(bundle / "draws.jsonl"), str(bundle / "predictions.jsonl"), "--schedule",
                         str(bundle / "targets.json"), "--decisions", str(bundle / "decisions.json"), "--out",
                         str(bundle / "report.md"), "--statuses", "accepted"])
    runs, preds, out = evaluate.stage6(inputs(bundle), Labels(inputs(bundle)))
    assert len(preds) == 216 and out["folders"][0]["layout"] == "bundle"
    assert [r["terminal_status"] for r in runs] == ["fallback", "not run"]
    (e,) = out["targets"]
    assert e["replayed"] == "replayed" and e["accepted_only"]["pairs"]          # the accepted twins' pairs scored
    assert (e["scorer"]["success"], e["scorer"]["end_to_end"]) == (False, False)
    assert (e["accepted_only"]["success"], e["accepted_only"]["end_to_end"]) == (False, False)
    assert json.loads((bundle / "decisions.json").read_text()) == recorded      # the bundle's, refreshed after D-071
    if (root / "dryrun-offered-ztzip" / "export" / "decisions.json").is_file():
        runs, preds, out = evaluate.stage6(inputs(root / "dryrun-offered-ztzip" / "export"),
                                           Labels(inputs(root / "dryrun-offered-ztzip" / "export")))
        assert not preds and [r["terminal_status"] for r in runs] == ["scored", "not run"]
        assert out["targets"][0]["replayed"] == "replayed" and out["targets"][0]["accepted_only"]["unavailable"]
    run = root / "dryrun-integrated-zip4j"
    for folder, why in ((run, "missing: decisions.json"), (run / "scoring", "does not hold")):
        with pytest.raises(SystemExit, match=why):
            evaluate.stage6(inputs(folder), Labels(inputs(folder)))


def test_a_bundle_whose_decisions_do_not_replay_is_refused(tmp_path):
    from lwt.stage6_records import is_draw_record
    legacy = inputs_at(tmp_path, stage6=(FIXTURE / "stage6",))
    _, _, made = evaluate.stage6(legacy, Labels(legacy))
    rows = evaluate.jsonl(FIXTURE / "stage6" / "records.jsonl")
    bundle = tmp_path / "bundle"
    bundle.mkdir()
    (bundle / "draws.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows if is_draw_record(r)))
    (bundle / "predictions.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows if not is_draw_record(r)))
    (bundle / "targets.json").write_text(json.dumps([{"target": e["target"], "cve": e["cve"]} for e in made["targets"]]))
    decisions = [e["accepted_only"] for e in made["targets"]]
    (bundle / "decisions.json").write_text(json.dumps(decisions))
    hashes = {n: evaluate.file_sha256(bundle / n) for n in ("draws.jsonl", "targets.json")}
    (bundle / "assembly.json").write_text(json.dumps({"switch": [{"cve": "CVE-2018-1002202", "decision": "qualifies"}],
                                                      "bundle": hashes, "cut": [],
                                                      "matched_compute": "retained", "exported": []}))
    inputs = inputs_at(tmp_path, stage6=(bundle,))
    _, preds, out = evaluate.stage6(inputs, Labels(inputs))
    assert out["targets"][0]["replayed"] == "replayed" and len(preds) == 3
    assert out["folders"][0]["assembly"]["hashes"] == "match"
    (bundle / "assembly.json").write_text(json.dumps({"bundle": hashes | {"targets.json": "0" * 64}}))
    with pytest.raises(SystemExit, match="assembly.json's hashes are not those of targets.json"):
        evaluate.stage6(inputs, Labels(inputs))
    (bundle / "assembly.json").unlink()
    cve = decisions[0]["cve"]                            # predict.json (review S6-PL-009): its CVEs left out, its count
    n = len(evaluate.jsonl(bundle / "predictions.jsonl"))
    (bundle / "predict.json").write_text(json.dumps({"unavailable": {}, "predictions": n}))
    assert len(evaluate.stage6(inputs, Labels(inputs))[1]) == 3
    for record, why in (({"unavailable": {cve: "no spec: x"}, "predictions": n}, f"{cve} was left out .*as available"),
                        ({"unavailable": {}, "predictions": n + 2}, f"counts {n + 2} predictions, predictions.jsonl "
                                                                    f"holds {n}")):
        (bundle / "predict.json").write_text(json.dumps(record))
        with pytest.raises(SystemExit, match=why):
            evaluate.stage6(inputs, Labels(inputs))
    (bundle / "predict.json").unlink()
    (bundle / "predictions.jsonl.partial").write_text("")
    with pytest.raises(SystemExit, match="predict did not finish"):
        evaluate.stage6(inputs, Labels(inputs))
    (bundle / "predictions.jsonl.partial").unlink()
    (bundle / "decisions.json").write_text(json.dumps([decisions[0] | {"success": "changed"}, *decisions[1:]]))
    with pytest.raises(SystemExit, match="does not replay"):
        evaluate.stage6(inputs, Labels(inputs))
    (bundle / "decisions.json").unlink()
    with pytest.raises(SystemExit, match="missing: decisions.json"):
        evaluate.stage6(inputs, Labels(inputs))


def test_an_assembled_bundle_of_three_targets_replays(tmp_path):
    """D-073, amendment 2: every qualifying target is exported, here three (the fixture's target under three names,
    stand-ins for mpxj, goomph and karaf), with a fourth target's schedule superseded. Each target's decisions replay,
    and the evaluator's summary keeps the four switch decisions and the three exported targets."""
    from lwt.stage6_records import is_draw_record
    names = ("zip4j a", "zip4j b", "zip4j c")
    rows = [{**r, "target": n} for n in names for r in evaluate.jsonl(FIXTURE / "stage6" / "records.jsonl")]
    legacy, bundle = tmp_path / "legacy", tmp_path / "bundle"
    for folder in (legacy, bundle):
        folder.mkdir()
    (legacy / "records.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))
    made = evaluate.stage6(inputs_at(tmp_path, stage6=(legacy,)), Labels(inputs_at(tmp_path, stage6=(legacy,))))[2]
    (bundle / "draws.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows if is_draw_record(r)))
    (bundle / "predictions.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows if not is_draw_record(r)))
    (bundle / "targets.json").write_text(json.dumps([{"target": n, "cve": "CVE-2018-1002202"} for n in names]))
    (bundle / "decisions.json").write_text(json.dumps([e["accepted_only"] for e in made["targets"]]))
    switch = [{"cve": f"CVE-2000-000{i}", "decision": "qualifies" if i < 4 else "does not qualify"}
              for i in (1, 2, 3, 4)]
    (bundle / "assembly.json").write_text(json.dumps({
        "switch": switch, "bundle": {n: evaluate.file_sha256(bundle / n) for n in ("draws.jsonl", "targets.json")},
        "exported": [{"schedule": f"s-{n[-1]}", "target": n} for n in names], "cut": [], "matched_compute": "retained",
        "audit": {"superseded": [{"schedule": "s-d", "target": "CVE-2000-0004", "draws": []}]}}))
    inputs = inputs_at(tmp_path, stage6=(bundle,))
    _, preds, out = evaluate.stage6(inputs, Labels(inputs))
    assert [(e["target"], e["replayed"]) for e in out["targets"]] == [(n, "replayed") for n in names]
    assert len(preds) == 3 * len(evaluate.stage6(inputs_at(tmp_path, stage6=(FIXTURE / "stage6",)),
                                                 Labels(inputs_at(tmp_path, stage6=(FIXTURE / "stage6",))))[1])
    assembly = out["folders"][0]["assembly"]
    assert (assembly["switch"], assembly["exported"], assembly["hashes"]) == (switch, list(names), "match")


def test_a_registry_only_stand_in_replays_with_the_registry(data_root, tmp_path, monkeypatch):     # S6-PL-002, round 2
    """zip4j as a held-out target would be: its development spec copied into a scratch registry, the built-in spec not
    used, its twins' labels accepted there (test labels, so that pairs are scored). The scorer's own report on that
    registry makes decisions.json; Stage 7 with the registry as --labels replays all 216 predictions and the accepted
    pairs strictly, and without --labels it stops, naming --labels."""
    from lwt import challenges, stage6_scoring
    export = data_root / "data" / "stage6" / "dryrun-integrated-zip4j" / "export"
    if not (export / "predictions.jsonl").is_file():
        pytest.skip("no Stage 6 dry-run bundle on this machine")
    cve = "CVE-2018-1002202"
    split = yaml.safe_load((REPO_ROOT / "configs" / "split.yaml").read_text())["subjects"]
    skip = frozenset(c for c, s in split.items() if s["role"].endswith("holdout"))
    bundle, registry = tmp_path / "bundle", tmp_path / "registry"
    bundle.mkdir()
    for name in ("draws.jsonl", "targets.json", "predictions.jsonl"):
        (bundle / name).write_bytes((export / name).read_bytes())

    def inputs(labels: Path | None) -> Inputs:
        return Inputs(LwtPaths(repo=REPO_ROOT, data=data_root), skip=skip, stage6=(bundle,), labels=labels)
    (registry / "specs").mkdir(parents=True)
    (registry / "specs" / f"{cve}.py").write_text(
        f"from lwt.challenges import *  # noqa: F403\n\nSPEC = {challenges.SUBJECTS[cve]!r}\n")
    evaluate.scorer_label_folder(inputs(None), Labels(inputs(None)), [cve],
                                 json.loads((export / "decisions.json").read_text()), registry)
    twins = evaluate.read_csv(registry / f"{cve}.twins.labels.csv")
    evaluate.write_csv(registry / f"{cve}.twins.labels.csv", [r | {"label_status": "accepted"} for r in twins],
                       list(twins[0]))
    monkeypatch.delitem(challenges.SUBJECTS, cve)                        # registry-only: the built-in spec is not used
    monkeypatch.setattr(LwtPaths, "private_evaluation", property(lambda self: registry))     # the scorer's registry
    stage6_scoring.main(["report", str(bundle / "draws.jsonl"), str(bundle / "predictions.jsonl"), "--schedule",
                         str(bundle / "targets.json"), "--decisions", str(bundle / "decisions.json"), "--out",
                         str(bundle / "report.md"), "--statuses", "accepted"])
    (recorded,) = json.loads((bundle / "decisions.json").read_text())
    assert recorded["pairs"] and not recorded["unavailable"]
    _, preds, out = evaluate.stage6(inputs(registry), Labels(inputs(registry)))
    (e,) = out["targets"]
    assert len(preds) == 216 and e["replayed"] == "replayed" and e["accepted_only"]["pairs"] == recorded["pairs"]
    with pytest.raises(SystemExit, match=f"specification of {cve} is not in the default registry.*--labels"):
        evaluate.stage6(inputs(None), Labels(inputs(None)))

    # A rejected drop (S6-LB-010): the operator rejected the label builder's drop of T06, which the label disposition's
    # final record keeps; predict copies the record into the bundle (labels_final.json, hashed in predict.json), the
    # scorer's report reads that copy and leaves item 3 undecided for T06, and Stage 7 reads the same copy, checks its
    # hash, replays the decision and keeps the field for the standalone replay.
    final = {"drops": {cve: {"spec_sha256": "s", "families": {"T06": {"decision": "reject-drop", "reason": "why"}}}},
             "item3_undecided": {cve: ["T06"]}}
    (bundle / "labels_final.json").write_text(json.dumps(final))
    predicted = {"evaluated": [], "unavailable": {}, "predictions": len(evaluate.jsonl(bundle / "predictions.jsonl")),
                 "labels_final": {"source": "labels/final.json", "sha256": evaluate.file_sha256(bundle / "labels_final.json")}}
    (bundle / "predict.json").write_text(json.dumps(predicted))
    stage6_scoring.main(["report", str(bundle / "draws.jsonl"), str(bundle / "predictions.jsonl"), "--schedule",
                         str(bundle / "targets.json"), "--decisions", str(bundle / "decisions.json"), "--out",
                         str(bundle / "report.md"), "--statuses", "accepted", "--replace"])   # this test's re-scoring
    (recorded,) = json.loads((bundle / "decisions.json").read_text())
    assert recorded["item3_undecided"] == {"T06": "why"}
    t = evaluate.tables(inputs(registry))
    (e,) = t["stage6"]["targets"]
    (exported,) = json.loads(t["selection_json"])
    assert e["replayed"] == "replayed" and exported["item3_undecided"] == {"T06": "why"}
    assert bundle / "labels_final.json" in t["stage6"]["inputs"]["files"]
    views = t["label_views"]["groups"]["replication"]
    anchors = [p for p in t["predictions"] if p["evaluation"] == "protocol A" and p["run_id"] in views["queries"]]
    assert evaluate.stage6_replay([exported], anchors, list(views["queries"]))["decisions"][
        f"{exported['folder']}/{exported['target']}"] == e["accepted_only"]
    (bundle / "predict.json").write_text(json.dumps(predicted | {"labels_final": {"sha256": "0" * 64}}))
    with pytest.raises(SystemExit, match="labels_final.json is not the copy .* that predict.json hashed"):
        evaluate.stage6(inputs(registry), Labels(inputs(registry)))
    (bundle / "predict.json").write_text(json.dumps(predicted | {"labels_final": None}))
    (bundle / "labels_final.json").unlink()                            # without the record, the decision differs
    with pytest.raises(SystemExit, match="the decision differs in item3_undecided"):
        evaluate.stage6(inputs(registry), Labels(inputs(registry)))

    # A terminal builder failure (exit 1): the chain ends unavailable, so predict leaves the target out and records
    # why in predict.json, and the scorer's report decides it unavailable for that reason (S6-PL-009, round 3).
    from types import SimpleNamespace

    from lwt import stage6_labels
    failed = tmp_path / "failed"
    failed.mkdir()
    for name in ("draws.jsonl", "targets.json"):
        failed.joinpath(name).write_bytes((export / name).read_bytes())
    (failed / "predictions.jsonl").write_text("")                     # none could run
    (registry / "specs" / f"{cve}.py").unlink()                       # the builder wrote no spec
    state, stop = stage6_labels._stop(SimpleNamespace(private_evaluation=registry), cve, "builder",
                                      [stage6_labels.PY, "scripts/stage6_label_builder.py"], 1)
    assert state == "unavailable" and stop["exit"] == 1
    (failed / "predict.json").write_text(json.dumps({"evaluated": [], "predictions": 0,
                                                     "unavailable": {cve: f"label chain: {stop['why']}"}}))
    stage6_scoring.main(["report", str(failed / "draws.jsonl"), str(failed / "predictions.jsonl"), "--schedule",
                         str(failed / "targets.json"), "--decisions", str(failed / "decisions.json"), "--out",
                         str(failed / "report.md"), "--statuses", "accepted"])
    (recorded,) = json.loads((failed / "decisions.json").read_text())
    assert recorded["unavailable"] == f"label chain: {stop['why']}"
    chain = Inputs(LwtPaths(repo=REPO_ROOT, data=data_root), skip=skip, stage6=(failed,), labels=registry)
    runs, preds, out = evaluate.stage6(chain, Labels(chain))
    (e,) = out["targets"]
    assert not preds and e["replayed"] == "replayed" and e["accepted_only"]["unavailable"] == recorded["unavailable"]
    assert [r["terminal_status"] for r in runs] == ["fallback", "not run"]


def test_the_manifest_lists_every_file_the_operation_gate_reads(tmp_path):     # label builder review S6-LB-016
    """The blind-audit loader reports what it reads as it reads it: each auditor's latest receipt, a failed or an
    excluded one too, and an accepted run's answer and latest program-digest backfill (its receipt records no
    programs). That is exactly what it opens, and the evaluator's manifest lists it."""
    from types import SimpleNamespace

    from lwt.stage6_scoring import audit_inputs, audit_writes
    registry = tmp_path / "registry"

    def run(auditor: str, name: str, stamp: str, **files: object) -> Path:
        folder = registry / f"{auditor}-blind" / name / stamp
        folder.mkdir(parents=True)
        for f, body in files.items():
            (folder / f.replace("__", ".")).write_text(json.dumps(body))
        return folder
    accepted = {"accepted": True, "error_kind": None, "stopped_by": None, "answer_problems": []}
    answer = {"challenges": [{"challenge_id": "a", "write": {"file": "A.java", "line": 3}}]}
    old = run("gpt-6.2-astra", "CVE-2099-0001", "20261124-000000", usage__json=accepted, answer__json=answer)
    gpt = run("gpt-6.2-astra", "CVE-2099-0001", "20261125-000000", usage__json=accepted, answer__json=answer,
              programs_backfill_1__json={"programs": {"a": "p0"}, "basis": "copy"},
              programs_backfill_2__json={"programs": {"a": "p1"}, "basis": "inferred"})
    opus = run("opus-5-5", "CVE-2099-0001", "20261125-000000", excluded__json={"reason": "not blind"},
               usage__json=accepted, answer__json=answer)
    twins = run("gpt-6.2-astra", "CVE-2099-0001.twins", "20261125-000000", exit__json={"exit_code": 1},
                outcome__json={"exit_code": 75, "why": "CLI failure (exit 1, 0 error events)"}, answer__json=answer)
    paths = SimpleNamespace(private_evaluation=registry)
    listed = audit_inputs(paths, "CVE-2099-0001")
    assert listed == sorted([gpt / "usage.json", gpt / "answer.json", gpt / "programs_backfill_2.json",
                             opus / "excluded.json", twins / "outcome.json"])     # a Codex run's outcome decides
    assert audit_writes(paths, "CVE-2099-0001")["a"] == {"gpt-6.2-astra": ("A.java", 3, "p1")}
    _, opened = evaluate.opened_by(audit_writes, paths, "CVE-2099-0001")
    assert opened == {p.resolve() for p in listed} and not any(p.is_relative_to(old.resolve()) for p in opened)
    inputs = inputs_at(tmp_path, labels=registry)
    into = {"files": [], "trees": []}
    evaluate.selection_inputs(inputs, [SimpleNamespace(cve="CVE-2099-0001", checks=[], variants=[], draws={})], [],
                              None, into)
    assert set(listed) <= set(into["files"])
