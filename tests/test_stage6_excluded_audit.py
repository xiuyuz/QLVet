"""The audit of the extension's excluded schedules (scripts/stage6_excluded_audit.py; Stage 6 gate review S6-003), on
synthetic schedules, a synthetic export and a ledger in tmp."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from lwt.config import LwtPaths

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import stage6_excluded_audit as audit  # noqa: E402

CUTOFF = "2026-11-24T01:36:42+08:00"
LAUNCH = """\
2026-11-23T18:15:17+08:00 s-scored CVE-0000-0001 target pgid=11 log=/x/s-scored.run.log; labels pgid=12 log=/x/l.log
2026-11-23T18:15:19+08:00 s-stopped CVE-0000-0004 target pgid=13 log=/x/s-stopped.run.log; labels pgid=14 log=/x/l.log
2026-11-23T18:15:21+08:00 s-excluded CVE-0000-0003 target pgid=15 log=/x/s-excluded.run.log; labels pgid=16 log=/x/l.log
2026-11-23T18:33:46+08:00 prepare small (CVE-0000-0009) pgid=17 log=/x/prepare.log
2026-11-23T18:54:16+08:00 stopped s-stopped (pgid 13) with SIGTERM: its label chain ended unavailable
2026-11-23T19:31:04+08:00 s-superseded CVE-0000-0002 target pgid=18 log=/x/s-superseded.run.log; labels pgid=19 log=/x/l.log
2026-11-24T01:36:12+08:00 CVE-0000-0002: ended unavailable
"""
TARGETS = """\
targets:
  CVE-0000-0001: {schedule: s-scored, status: running}
  CVE-0000-0002: {schedule: s-superseded, status: running}
  CVE-0000-0003:
    schedule: s-excluded
    status: excluded
    reason: >-
      A file read, not a write (EX-003). Its schedule had completed both
      draws; its label chain was stopped.
  CVE-0000-0004: {schedule: s-stopped, status: ineligible, reason: "No target method holds the check (EX-004)."}
  CVE-0000-0005: {status: excluded, reason: "Never run."}
"""
SCHEDULES = {"s-scored": "CVE-0000-0001", "s-superseded": "CVE-0000-0002", "s-excluded": "CVE-0000-0003",
             "s-stopped": "CVE-0000-0004"}
COMPLETE = {"status": "scored", "reason": "", "run_status": "complete"}


@pytest.fixture
def world(tmp_path):
    """Four launched schedules of two draws each in a data root in tmp, every draw with a run whose usage the ledger
    settles (s-stopped's second draw: no manifest, and one invocation whose usage never arrived); an export of
    s-scored, with s-superseded superseded; a launch log; and the targets' reasons."""
    from lwt.budget import Caps, Ledger, Usage
    from lwt.schemas import BillingChannel
    paths = LwtPaths(repo=tmp_path / "repo", data=tmp_path / "data")
    stage6 = paths.data / "data" / "stage6"
    ledger, unresolved = Ledger(paths.ledger), {}
    for i, (name, cve) in enumerate(SCHEDULES.items()):
        folder = stage6 / name
        folder.mkdir(parents=True)
        (folder / "schedule.json").write_text(json.dumps({"name": name, "targets": [cve], "fits": ["/f/1", "/f/2"],
                                                          "fit_digests": ["d1", "d2"]}))
        for k in (1, 2):
            draw = folder / f"{cve}-d{k}"
            (draw / "controls").mkdir(parents=True)
            run = f"run-{name}-{k}"
            (draw / "synthesis.run").write_text(run + "\n")
            inv = ledger.begin(run_id=run, stage="stage6-target", provider="anthropic", harness="claude-code",
                               harness_version="x", channel=BillingChannel.SUBSCRIPTION, role="experiment",
                               requested_model="m", caps=Caps())
            if (name, k) == ("s-stopped", 2):                        # stopped in its factoring
                (draw / "factoring.run").write_text(f"{run}-factoring\n")
                lost = ledger.begin(run_id=f"{run}-factoring", stage="stage6-target", provider="anthropic",
                                    harness="claude-code", harness_version="x", channel=BillingChannel.SUBSCRIPTION,
                                    role="experiment", requested_model="m", caps=Caps())
                ledger.settle(lost, None, returned_model=None)       # its usage never arrived
                unresolved[name] = lost
            else:
                (draw / "manifest.json").write_text(json.dumps(COMPLETE))
            ledger.settle(inv, Usage(1000 * (i + 1), 0, 0, 10 * k), returned_model="m")
    labels = stage6 / "labels"
    labels.mkdir()
    (labels / "CVE-0000-0002.json").write_text(json.dumps({"status": "unavailable", "stop": {
        "step": "builder", "why": "spec unavailable: the spec failed the checks after 2 window(s): placement"}}))
    bundle = stage6 / "export"
    bundle.mkdir()
    (bundle / "draws.jsonl").write_text("".join(json.dumps({"target": "CVE-0000-0001", "cve": "CVE-0000-0001",
                                                            "draw": k, "status": "scored"}) + "\n" for k in (1, 2)))
    (bundle / "assembly.json").write_text(json.dumps({
        "cutoff": CUTOFF, "exported": [{"schedule": "s-scored", "target": "CVE-0000-0001"}], "cut": [],
        "switch": [{"cve": "CVE-0000-0001", "decision": "qualifies", "at": CUTOFF},
                   {"cve": "CVE-0000-0002", "decision": "does not qualify", "at": CUTOFF}],
        "audit": {"superseded": [{"schedule": "s-superseded", "target": "CVE-0000-0002", "draws": [   # frozen costs
                      {"label": f"CVE-0000-0002 draw {k}", "tokens": 2000 + 10 * k, "unresolved": []} for k in (1, 2)]}],
                  "superseded_target_run_tokens": 2010 + 2020, "unresolved_invocations": []}}))
    (stage6 / "launch.log").write_text(LAUNCH)
    (tmp_path / "targets.yaml").write_text(TARGETS)
    return paths, bundle, unresolved


def _run(paths, bundle, tmp_path, *args: str) -> tuple[int, dict, str]:
    out = tmp_path / "out"
    code = audit.main(["--bundle", str(bundle), "--targets", str(tmp_path / "targets.yaml"), "--out", str(out),
                       *args], paths=paths)
    return code, json.loads((out / "excluded_audit.json").read_text()), (out / "excluded_audit.md").read_text()


def _audit(tmp_path) -> dict[str, bytes]:
    return {p.name: p.read_bytes() for p in (tmp_path / "out").iterdir()}


def test_every_launched_draw_outside_the_scored_cohort_gets_one_terminal_row(world, tmp_path):
    """The reviewer's case: of four launched schedules, one is exported, one superseded, and two were never
    assembled, one complete but excluded and one stopped with its second draw in its factoring. Each draw outside the
    scored cohort gets its terminal state, its reason (targets.yaml's for D-075; a superseded target's switch record
    and label chain), its settled tokens and its unresolved invocation; the totals add up, and the launch inventory
    is reconciled."""
    paths, bundle, unresolved = world
    code, rec, md = _run(paths, bundle, tmp_path, "--launch-log", str(paths.data / "data/stage6/launch.log"))
    assert code == 0 and rec["problems"] == []
    assert rec["inputs"]["launched"] == ["s-scored", "s-stopped", "s-excluded", "s-superseded"]   # target starts only
    assert [(i["schedule"], i["assembly"], i["scored"], i["listed"]) for i in rec["inventory"]] == [
        ("s-scored", "exported", 2, 0), ("s-stopped", "not assembled", 0, 2), ("s-excluded", "not assembled", 0, 2),
        ("s-superseded", "superseded", 0, 2)]
    rows = {(r["schedule"], r["draw"]): r for r in rec["rows"]}
    assert {k: (r["state"], r["tokens"], r["unresolved"]) for k, r in rows.items()} == {
        ("s-stopped", 1): ("complete but excluded", 4010, []),
        ("s-stopped", 2): ("stopped or interrupted", 4020, [unresolved["s-stopped"]]),
        ("s-excluded", 1): ("complete but excluded", 3010, []), ("s-excluded", 2): ("complete but excluded", 3020, []),
        ("s-superseded", 1): ("superseded", 2010, []), ("s-superseded", 2): ("superseded", 2020, [])}
    assert rows["s-stopped", 2]["manifest"] is None and rows["s-stopped", 2]["runs"] == [
        "run-s-stopped-2", "run-s-stopped-2-factoring"]
    assert (rows["s-excluded", 1]["decision"], rows["s-excluded", 1]["reason"]) == (
        "D-075 (targets.yaml: excluded)", "A file read, not a write (EX-003). Its schedule had completed both draws; "
                                          "its label chain was stopped.")
    assert rows["s-stopped", 2]["decision"] == "D-075 (targets.yaml: ineligible)"
    assert rows["s-superseded", 1]["decision"] == "D-081" and rows["s-superseded", 1]["reason"] == (
        f"its target did not qualify at the cutoff ({CUTOFF}): its switch record says \"does not qualify\"; its label "
        "chain ended unavailable: spec unavailable: the spec failed the checks after 2 window(s): placement")
    totals = rec["totals"]
    assert totals["by_schedule"] == {"s-stopped": 8030, "s-excluded": 6030, "s-superseded": 4030}
    assert (totals["tokens"], totals["unresolved"]) == (18090, [unresolved["s-stopped"]])
    assert totals["superseded_here"] == totals["superseded_in_assembly"] == 4030
    assert "| s-stopped | CVE-0000-0004 | 2 | stopped or interrupted | 4,020 | " in md
    assert "| **All** | | | | **18,090** | 1 |" in md
    assert ("Every launched schedule is exported, superseded or listed above, and every assembled schedule was "
            "launched. The superseded draws' settled tokens, 4,030, and their unresolved invocations are the cost "
            "frozen in assembly.json's audit.") in md


def test_a_reconciliation_failure_writes_nothing_and_keeps_the_previous_audit(world, tmp_path, capsys):
    """Review S6-003, rounds 2 and 3: each failure is printed, the script exits 1, and the previous generated audit
    stays as it was. The reviewer's case: a ledger without the extension's invocations settles nothing, which the
    superseded draws' cost frozen in assembly.json contradicts. Also: a launched schedule without a schedule, an
    assembled one that was not launched, and an exported draw that is neither scored nor cut. A cut draw gets its
    cut's reason."""
    from types import SimpleNamespace

    from lwt.budget import Ledger
    paths, bundle, _ = world
    log = ["--launch-log", str(paths.data / "data/stage6/launch.log")]
    assert _run(paths, bundle, tmp_path, *log)[0] == 0
    kept = _audit(tmp_path)
    capsys.readouterr()

    def refused(*args: str, problems: list[str], at=paths) -> None:
        assert audit.main(["--bundle", str(bundle), "--targets", str(tmp_path / "targets.yaml"), "--out",
                           str(tmp_path / "out"), *args], paths=at) == 1
        err = capsys.readouterr().err
        assert err.startswith("the audit does not reconcile, so nothing is written and the previous audit stays:")
        assert all(f"- {p}" in err for p in problems), err
        assert _audit(tmp_path) == kept
    scratch = SimpleNamespace(data=paths.data, ledger=tmp_path / "scratch" / "usage.sqlite3")
    empty = Ledger(scratch.ledger)                                    # an incomplete ledger: none of these runs
    refused(*log, at=scratch, problems=[
        f"CVE-0000-0002 draw {k} (s-superseded): the ledger settles 0 tokens with 0 unresolved invocation(s), but "
        f"assembly.json's audit froze {2000 + 10 * k:,} with 0: the ledger is not the one the bundle was assembled "
        "with" for k in (1, 2)])
    empty.close()
    refused("--schedule", "s-excluded", "--schedule", "s-gone", problems=[
        f"s-gone: launched, but it has no schedule ({paths.data / 'data/stage6/s-gone/schedule.json'})",
        "s-scored: assembled, but not among the launched schedules",
        "s-superseded: assembled, but not among the launched schedules"])
    (bundle / "draws.jsonl").write_text(json.dumps({"target": "CVE-0000-0001", "cve": "CVE-0000-0001", "draw": 1,
                                                    "status": "scored"}) + "\n")
    refused(*log, problems=["CVE-0000-0001 draw 2 (s-scored): exported, but neither in draws.jsonl nor cut",
                            "CVE-0000-0001 draw 2 (s-scored): no recorded reason"])
    assembly = json.loads((bundle / "assembly.json").read_text())
    assembly["cut"] = [{"schedule": "s-scored", "label": "CVE-0000-0001 draw 2", "why": "the time it needs"}]
    (bundle / "assembly.json").write_text(json.dumps(assembly))
    code, rec, _ = _run(paths, bundle, tmp_path, *log)
    (cut,) = [r for r in rec["rows"] if r["schedule"] == "s-scored"]
    assert code == 0 and (cut["state"], cut["reason"], cut["tokens"]) == ("cut", "the time it needs", 1020)
