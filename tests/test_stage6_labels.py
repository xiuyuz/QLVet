"""Stage 6's label chain and its guard (lwt.stage6_labels; pre-launch review S6-PL-003, S6-PL-009, S6-PL-012), with
every step's command faked."""

from __future__ import annotations

import json
import os
import subprocess
import sys

import pytest

from lwt import challenges
from lwt import stage6_labels as sl
from lwt.config import LwtPaths

A, B = "CVE-2020-35460", "CVE-2022-26049"          # two subjects' names; nothing of them is read


@pytest.fixture
def world(tmp_path, monkeypatch):
    """A data root and an evaluator registry in tmp; every step's command recorded, its exit code from FAIL."""
    paths = LwtPaths(repo=tmp_path / "repo", data=tmp_path / "data")
    monkeypatch.setenv("LWT_DATA_ROOT", str(paths.data))
    calls, fail = [], {}

    def call(cmd):
        calls.append(cmd)
        return next((code for key, code in fail.items() if all(k in cmd for k in key)), 0)
    monkeypatch.setattr(sl, "_call", call)
    monkeypatch.setattr(sl, "_capture", _builder_drops)
    INSTALLED.clear()
    return paths, calls, fail


BUILDER = ("scripts/stage6_label_builder.py",)


def _publish(paths, *sets):
    root = paths.data / "data" / "challenges"
    root.mkdir(parents=True, exist_ok=True)
    for s in sets:
        (root / f"{s}.public.jsonl").write_text("")


INSTALLED: dict[str, dict] = {}                  # CVE -> its installed spec's digest and standing drops


def _builder_drops(cmd):
    """`stage6_label_builder.py --cve CVE --drops --json`, as the builder answers it: exit 1 with no installed spec."""
    cve = cmd[cmd.index("--cve") + 1]
    if cve not in INSTALLED:
        return subprocess.CompletedProcess(cmd, 1, "", f"{cve}: no installed spec, so no drops to review")
    spec = INSTALLED[cve]
    return subprocess.CompletedProcess(cmd, 0, json.dumps({
        "cve": cve, "run_id": "b-1", "spec_sha256": spec["sha"],
        "drops": [{"family": f, **d} for f, d in sorted(spec["drops"].items())]}), "")


def _applicability(paths, cve, drops, sha="spec-1"):
    """CVE's installed spec, with digest SHA and its standing DROPS (family -> bases, reason, verified)."""
    INSTALLED[cve] = {"sha": sha, "drops": drops}


def _script(cmd) -> str:
    return cmd[2] if cmd[1] == "-m" else cmd[1] if cmd[0] == sys.executable else cmd[0]


def test_a_chain_runs_its_steps_in_order_and_ends_with_a_terminal_marker(world):
    paths, calls, _ = world
    rec = sl.run(paths, A)
    assert [_script(c) for c in calls] == [
        "scripts/stage6_label_builder.py", "scripts/prepare_challenges.py", "scripts/prepare_twins.py",
        "scripts/label_review.sh", "scripts/label_review.sh", "lwt.label_check", "lwt.label_check",
        "scripts/label_disposition.py", "scripts/label_disposition.py"]
    assert [c[-1] for c in calls[3:7]] == [A, f"{A}.twins"] * 2          # each checker on each manifest, one by one
    assert calls[-1][-1] == "--twins"
    marker = json.loads((paths.data / "data/stage6/labels" / f"{A}.json").read_text())
    assert marker == rec and (rec["status"], rec["stop"], rec["current"]) == ("complete", None, None) and rec["ended"]
    assert [s["step"] for s in rec["steps"]] == ["builder", "challenges", "twins", "astra", "astra", "opus", "opus",
                                                 "disposition", "disposition"]
    assert all(s["exit"] == 0 for s in rec["steps"])
    assert rec["receipts"]["builder"] == [f"private_evaluation/label-builder/{A}/"]        # its evaluator costs
    with pytest.raises(SystemExit, match="not run again"):
        sl.run(paths, A, "opus")                                  # a complete chain is never run again


def test_the_marker_records_the_maven_central_base_its_steps_fetch_from(world, monkeypatch):     # D-075
    from lwt.config import MAVEN_CENTRAL
    paths, _, _ = world
    monkeypatch.delenv("LWT_MAVEN_CENTRAL", raising=False)
    assert sl.run(paths, A)["maven_central"] == MAVEN_CENTRAL
    monkeypatch.setenv("LWT_MAVEN_CENTRAL", "https://maven-central.storage-download.googleapis.com/maven2/")
    assert sl.run(paths, B)["maven_central"] == "https://maven-central.storage-download.googleapis.com/maven2"


def test_a_builder_without_a_spec_makes_the_spec_unavailable_for_good(world):
    """S6-PL-012: the builder's exit 1 is terminal; nothing after it runs, the reason is its outcome file's, and no
    rerun is allowed, from the builder or any later step."""
    paths, calls, fail = world
    fail[BUILDER] = 1
    outcome = paths.private_evaluation / "label-builder" / A / "outcome.json"
    outcome.parent.mkdir(parents=True)
    outcome.write_text(json.dumps({"cve": A, "outcome": "unavailable",
                                   "why": "the spec failed the checks after 2 window(s): placement"}))
    rec = sl.run(paths, A)
    assert len(calls) == 1 and rec["status"] == "unavailable"
    assert rec["stop"] == {"step": "builder", "exit": 1, "why": "spec unavailable: the spec failed the checks after "
                                                                "2 window(s): placement (private_evaluation/"
                                                                f"label-builder/{A}/outcome.json)"}
    for start in (None, "builder", "challenges"):
        with pytest.raises(SystemExit, match="not run again"):
            sl.run(paths, A, start)
    assert sl.guard(paths, [A])[A]["why"].startswith("spec unavailable")      # terminal: §7 may go on without it


def test_a_resumable_builder_stop_waits_and_resumes_only_from_the_builder(world):
    """The builder's exit 75 (a window that did not end cleanly, or a stopped process) leaves the chain "stopped": not
    terminal, so §7 waits; it resumes only with --from builder, whose own run keeps its remaining windows."""
    paths, calls, fail = world
    fail[BUILDER] = sl.RESUMABLE
    rec = sl.run(paths, A)
    assert (rec["status"], rec["stop"]["step"], rec["stop"]["exit"]) == ("stopped", "builder", 75) and len(calls) == 1
    with pytest.raises(SystemExit, match="stopped, resumable"):
        sl.guard(paths, [A])
    for start in (None, "challenges"):
        with pytest.raises(SystemExit, match="--from builder"):
            sl.run(paths, A, start)
    del fail[BUILDER]
    rec = sl.run(paths, A, "builder")
    assert rec["status"] == "complete" and [e["status"] for e in rec["earlier"]] == ["stopped"]
    assert sl.main(["run", "--cve", B]) == 0 and sl.main(["status", "--cve", A, "--cve", B]) == 0


def test_a_step_killed_by_a_signal_is_a_resumable_stop(world):
    """A builder whose process was killed (e.g. out of memory) can resume: the builder's own record decides whether
    its allowance remains (it refuses a fresh one)."""
    paths, _, fail = world
    fail[BUILDER] = -9
    rec = sl.run(paths, A)
    assert (rec["status"], rec["stop"]["why"]) == ("stopped", "stopped, resumable: stage6_label_builder.py was killed "
                                                              "by signal 9 (resume with --from builder)")
    del fail[BUILDER]
    assert sl.run(paths, A, "builder")["status"] == "complete"


def test_a_stopped_later_step_resumes_exactly_where_it_stopped(world):
    paths, calls, fail = world
    fail[("scripts/label_review.sh",)] = sl.RESUMABLE         # a rate-limit stop of the blind check (exit 75)
    assert sl.run(paths, A)["stop"]["step"] == "astra"
    with pytest.raises(SystemExit, match="--from astra"):
        sl.run(paths, A, "challenges")                        # never from an earlier or a later step
    del fail[("scripts/label_review.sh",)]
    calls.clear()
    rec = sl.run(paths, A, "astra")
    assert [_script(c) for c in calls] == ["scripts/label_review.sh", "scripts/label_review.sh", "lwt.label_check",
                                           "lwt.label_check", "scripts/label_disposition.py",
                                           "scripts/label_disposition.py"]
    assert rec["status"] == "complete" and [e["stop"]["step"] for e in rec["earlier"]] == ["astra"]


EXCEPTION = "D-999"                     # an operator's recorded decision, as `--exception` takes it (the test's own)


@pytest.mark.parametrize("step, failing", [
    ("challenges", ("scripts/prepare_challenges.py",)), ("twins", ("scripts/prepare_twins.py",)),
    ("astra", ("scripts/label_review.sh", f"{A}.twins")),         # a rejected blind answer on the twins
    ("opus", ("lwt.label_check", A)), ("disposition", ("scripts/label_disposition.py", "--twins"))])
def test_a_chain_unavailable_after_the_builder_resumes_only_by_a_recorded_exception(world, monkeypatch, step, failing):
    """Review S6-007: a chain that ended "unavailable" at any step, a rejected blind answer (exit 1) among them, is
    terminal, as one unavailable at the builder is. `--from` that step is refused; only the operator's recorded
    exception (`--from STEP --exception DECISION`) resumes it, from that step, rerunning only its commands that did not
    finish. The new marker records the decision, the step and why the chain was unavailable, and keeps the old one."""
    paths, calls, fail = world
    fail[failing] = 1
    old = sl.run(paths, A)
    assert (old["status"], old["stop"]["step"], old["stop"]["exit"]) == ("unavailable", step, 1)
    with pytest.raises(SystemExit, match=rf"ended unavailable: it is not run again, except by the operator's recorded "
                                         rf"decision \(--from {step} --exception DECISION\)"):
        sl.run(paths, A, step)
    for start in (None, "builder", *(s for s in sl.STEPS if s != step)):         # only from the step where it ended
        with pytest.raises(SystemExit, match=rf"--exception resumes only .*its chain is unavailable at {step}\)"):
            sl.run(paths, A, start, exception=EXCEPTION)
    del fail[failing]
    calls.clear()
    monkeypatch.setattr(sl.LwtPaths, "from_env", classmethod(lambda cls: paths))     # the test's registry, not ours
    assert sl.main(["run", "--cve", A, "--from", step, "--exception", EXCEPTION]) == 0
    assert all(k in calls[0] for k in failing)                       # the command that had failed runs first
    rec = json.loads((sl.folder(paths) / f"{A}.json").read_text())
    assert (rec["status"], rec["from"]) == ("complete", step)
    assert rec["exception"] == {"decision": EXCEPTION, "step": step, "unavailable": old["stop"]["why"]}
    assert rec["earlier"] == [{k: v for k, v in old.items() if k != "earlier"}]


def test_an_exception_resumes_only_an_unavailable_chain_and_never_the_builder(world):
    """Review S6-007: `--exception` is refused for a chain that has not run, a stopped one (`--from` alone resumes
    that), a complete one, and one unavailable at the builder, which only `--rerun-builder` reruns (amendment 3); the
    two decisions never go together."""
    paths, _, fail = world
    with pytest.raises(SystemExit, match=r"--exception resumes only .*\(its chain is not run\)"):
        sl.run(paths, A, "astra", exception=EXCEPTION)
    fail[("scripts/label_review.sh",)] = sl.RESUMABLE
    sl.run(paths, A)
    with pytest.raises(SystemExit, match=r"\(its chain is stopped at astra\)"):
        sl.run(paths, A, "astra", exception=EXCEPTION)
    del fail[("scripts/label_review.sh",)]
    assert sl.run(paths, A, "astra")["status"] == "complete"
    with pytest.raises(SystemExit, match=r"\(its chain is complete\)"):
        sl.run(paths, A, "astra", exception=EXCEPTION)
    fail[BUILDER] = 1
    sl.run(paths, B)
    with pytest.raises(SystemExit, match=r"except by the operator's recorded decision \(--rerun-builder DECISION\)"):
        sl.run(paths, B, "builder")
    with pytest.raises(SystemExit, match=r"\(its chain is unavailable at builder\)"):
        sl.run(paths, B, "builder", exception=EXCEPTION)
    with pytest.raises(SystemExit, match="and alone"):
        sl.run(paths, B, rerun_builder="D-073", exception=EXCEPTION)
    with pytest.raises(SystemExit):
        sl.main(["run", "--cve", B, "--rerun-builder", "D-073", "--exception", EXCEPTION])   # one or the other


def test_a_preparation_stopped_by_a_failed_download_is_resumable(world):
    """Review S6-007: a twin preparation whose download fails (as when Maven Central answered HTTP 429 on 23 Nov,
    D-075) now exits 75 (prepare_challenges.resumable), so the chain is "stopped" at the twins, not unavailable, and
    `--from twins` resumes it without an exception."""
    paths, _, fail = world
    fail[("scripts/prepare_twins.py",)] = sl.RESUMABLE
    rec = sl.run(paths, A)
    assert (rec["status"], rec["stop"]["step"], rec["stop"]["exit"]) == ("stopped", "twins", 75)
    assert rec["stop"]["why"] == ("stopped, resumable: prepare_twins.py could not finish (the machine's storage, or a "
                                  "failed download) (resume with --from twins)")
    del fail[("scripts/prepare_twins.py",)]
    rec = sl.run(paths, A, "twins")
    assert rec["status"] == "complete" and "exception" not in rec


def test_the_guard_refuses_while_a_chain_is_running_unfinished_or_missing(world):
    paths, _, _ = world
    with pytest.raises(SystemExit, match="has not run"):
        sl.guard(paths, [A])
    marker = paths.data / "data/stage6/labels" / f"{A}.json"
    marker.parent.mkdir(parents=True)
    marker.write_text(json.dumps({"cve": A, "status": "running", "pid": os.getpid(), "current": "opus", "steps": []}))
    for refused in (lambda: sl.guard(paths, [A]), lambda: sl.agreement(paths, [A]), lambda: sl.drops(paths, [A]),
                    lambda: sl.disposition(paths, [A], final=True), lambda: sl.ready(paths, [A])):
        with pytest.raises(SystemExit, match="running"):
            refused()
    with pytest.raises(SystemExit, match="is running"):
        sl.run(paths, A, "opus")                                  # one chain per subject at a time
    gone = subprocess.Popen([sys.executable, "-c", "pass"])
    gone.wait()
    marker.write_text(json.dumps({"cve": A, "status": "running", "pid": gone.pid, "current": "opus", "steps": []}))
    with pytest.raises(SystemExit, match="stopped without finishing.*--from opus"):
        sl.guard(paths, [A])
    assert sl.main(["status", "--cve", A]) == 1
    assert sl.run(paths, A, "opus")["status"] == "complete"     # resumed at the step that was running


def test_the_operators_commands_name_the_assembled_exports_targets_with_bundle(world, tmp_path, capsys):
    """D-073, amendment 2: `--bundle DIR` names the CVEs of the export's targets.json (every target that qualified),
    as the same --cve flags would; a target that was not exported is not asked about."""
    paths, _, _ = world
    assert sl.main(["run", "--cve", A]) == 0
    capsys.readouterr()
    bundle = tmp_path / "bundle"
    bundle.mkdir()
    (bundle / "targets.json").write_text(json.dumps([{"target": A, "cve": A}]))       # B did not qualify
    assert sl.main(["status", "--bundle", str(bundle)]) == 0
    assert list(json.loads(capsys.readouterr().out)) == [A]
    (bundle / "targets.json").write_text(json.dumps([{"target": c, "cve": c} for c in (A, B)]))
    assert sl.main(["status", "--bundle", str(bundle)]) == 1                             # B's chain is needed now
    assert list(json.loads(capsys.readouterr().out)) == [A, B]
    with pytest.raises(SystemExit):
        sl.main(["status", "--cve", A, "--bundle", str(bundle)])                       # one or the other


def test_the_operators_label_commands_run_on_prepared_sets_only(world, capsys):
    """S6-PL-009: a subject whose spec is unavailable is skipped with its reason; a set under preparation is not
    prepared; the drops are listed per prepared subject; the final run passes a set's resolutions file and records
    the chains it followed."""
    paths, calls, fail = world
    sl.run(paths, A)
    fail[(*BUILDER, B)] = 1                                   # B's builder ends without a spec
    sl.run(paths, B)
    _publish(paths, A, f"{A}.twins")
    calls.clear()
    assert sl.agreement(paths, [A, B]) == 0
    assert calls == [[sys.executable, "scripts/label_agreement.py", A, f"{A}.twins"]]
    assert f"{B}: no prepared label set (spec unavailable" in capsys.readouterr().out
    calls.clear()
    assert sl.drops(paths, [A, B]) == 0
    assert calls == [[sys.executable, "scripts/stage6_label_builder.py", "--cve", A, "--drops"]]
    calls.clear()
    assert sl.disposition(paths, [A, B], show=True) == 0
    assert [c[2:] for c in calls] == [["--cve", A, "--show-disagreements"], ["--cve", A, "--twins",
                                                                             "--show-disagreements"]]
    resolutions = paths.private_evaluation / f"{A}.twins.resolutions.csv"
    resolutions.parent.mkdir(parents=True, exist_ok=True)
    resolutions.write_text("challenge_id,decision,reason\n")
    _applicability(paths, A, {})                                      # no standing drop
    calls.clear()
    assert sl.disposition(paths, [A, B], final=True) == 0
    assert [c[2:] for c in calls] == [["--cve", A], ["--cve", A, "--twins", "--resolutions", str(resolutions)]]
    final = json.loads((paths.data / "data/stage6/labels/final.json").read_text())
    assert set(final["chains"]) == {A, B} and final["sets"][f"{A}.twins"]["resolutions"] == str(resolutions)
    challenges.preparing(paths.data / "data" / "challenges", A, "twins").write_text("")     # a rerun in progress
    assert sl.prepared(paths, A) == []


def test_scoring_needs_the_final_disposition_after_every_chain(world):
    """S6-PL-003: the labels are final only when every chain has ended and the final disposition followed them."""
    paths, _, fail = world
    fail[("scripts/label_review.sh",)] = 1
    sl.run(paths, A)
    fail[BUILDER] = 1
    sl.run(paths, B)
    with pytest.raises(SystemExit, match="final disposition has not run"):
        sl.ready(paths, [A, B])
    sl.disposition(paths, [A, B], final=True)
    assert list(sl.ready(paths, [A, B])) == [A, B]              # neither is scored, each with its reason
    fail.clear()
    sl.run(paths, A, "astra", exception=EXCEPTION)              # resumed after the final disposition (S6-007)
    with pytest.raises(SystemExit, match="did not follow"):
        sl.ready(paths, [A, B])
    sl.disposition(paths, [A, B], final=True)
    assert list(sl.ready(paths, [A, B])) == [B] and sl.ready(paths, [A, B])[B].startswith("spec unavailable")


def test_the_final_disposition_needs_the_operators_decision_on_every_standing_drop(world, capsys):
    """S6-LB-010: the builder's standing drops are shown, and the final disposition refuses, before it writes anything,
    until each has a decision; an accepted drop leaves its family out with the reason, a rejected one leaves §5 item 3
    undecided for that family (final.json "item3_undecided", which the scorer reads)."""
    paths, calls, _ = world
    sl.run(paths, A)
    _publish(paths, A, f"{A}.twins")
    with pytest.raises(SystemExit, match="drops cannot be read.*no installed spec"):    # the builder's exit 1
        sl.disposition(paths, [A], final=True)
    _applicability(paths, A, {"T06": {"reason": "no block", "verified": None, "bases": ["vulnerable", "fixed"]},
                              "T07": {"reason": "no rename", "verified": None, "bases": ["vulnerable", "fixed"]}})
    decisions = paths.private_evaluation / f"{A}.drops.csv"
    decisions.parent.mkdir(parents=True, exist_ok=True)
    for rows, why in (("", r"no decision on the standing drop of \['T06', 'T07'\]"),
                      ("T06,accept-drop,the method has no block,spec-1\n", r"\['T07'\]"),
                      ("T06,accept-drop,x,spec-1\nT07,maybe,y,spec-1\n", "needs a decision"),
                      ("T06,accept-drop,x,spec-1\nT07,reject-drop,y,spec-1\nT08,accept-drop,z,spec-1\n",
                       "T08: not a standing drop"),
                      ("T06,accept-drop,x,spec-1\nT06,reject-drop,y,spec-1\nT07,reject-drop,z,spec-1\n",
                       "more than one decision"),
                      ("T06,accept-drop,x,spec-0\nT07,reject-drop,y,spec-1\n",
                       r"decisions on \['T06'\] were made for another spec")):
        decisions.write_text("family,decision,reason,spec_sha256\n" + rows)
        calls.clear()
        with pytest.raises(SystemExit, match=why):
            sl.disposition(paths, [A], final=True)
        assert calls == [] and not (paths.data / "data/stage6/labels/final.json").exists()   # nothing written
    decisions.write_text("family,decision,reason,spec_sha256\nT06,accept-drop,the target method has no block,spec-1\n"
                         "T07,reject-drop,the rename applies to the target method,spec-1\n")
    sl.drops(paths, [A])
    assert f"{A}: installed spec spec-1; 2 drop decision(s) recorded" in capsys.readouterr().out
    assert sl.disposition(paths, [A], final=True) == 0
    final = json.loads((paths.data / "data/stage6/labels/final.json").read_text())
    assert final["drops"][A]["families"]["T06"]["decision"] == "accept-drop"
    assert final["drops"][A]["families"]["T06"]["reason"] == "the target method has no block"
    assert (final["drops"][A]["spec_sha256"], final["drops"][A]["run_id"]) == ("spec-1", "b-1")
    assert final["item3_undecided"] == {A: ["T07"]} and final["drops"][A]["sha256"]
    assert sl.ready(paths, [A]) == {}
    _applicability(paths, A, INSTALLED[A]["drops"], sha="spec-2")      # the spec was installed again
    with pytest.raises(SystemExit, match=r"made for another spec than the installed one \(spec-2\)"):
        sl.disposition(paths, [A], final=True)                         # the decisions must be reviewed again


def test_the_disagreement_preview_after_the_final_disposition_changes_nothing(world, monkeypatch, capsys):
    """Review S6-004, the reviewer's case, on the synthetic label fixture with both checkers' receipts: the final
    disposition accepts ZS-2 by the operator's accept-other-label resolution. The documented preview after it
    (`disposition --bundle B --show-disagreements`) shows the disagreement and writes nothing: the resolved row,
    every file of the registry and the label folder, final.json included, stay as they were, and the scoring's guard
    still holds. The final record binds each reviewed file it wrote, so a reviewed file rewritten after it (here a
    disposition run without the resolutions) is refused until the final run is made again."""
    import csv

    from lwt.label_check import programs
    from lwt.provenance import file_sha256
    from test_label_check import DISAGREES, LABELS, OPUS_RECEIPT, _manifest, _run, label_disposition
    paths, calls, _ = world
    pe, root = paths.private_evaluation, paths.data / "data" / "challenges"
    pe.mkdir(parents=True)
    (pe / f"{A}.labels.csv").write_text(LABELS.replace("C-1", A))         # the construction labels of ZS-1 to ZS-3
    _manifest(paths.data / "data", A, (1, 2, 3))                          # their public manifest and trees
    shown = programs(root / f"{A}.public.jsonl")
    _run(pe, "gpt-6.2-astra", "20261123-100000", DISAGREES, cve=A, programs=shown, exit={"exit_code": 0})
    _run(pe, "opus-5-5", "20261123-100000", DISAGREES, cve=A, programs=shown, usage=OPUS_RECEIPT)   # ZS-2: both C C

    def call(cmd):                         # the disposition runs for real on this registry; the other steps are faked
        calls.append(cmd)
        return (label_disposition.main(cmd[2:], root=pe, challenges=root, roles={A: "course_holdout"})
                if "scripts/label_disposition.py" in cmd else 0)
    monkeypatch.setattr(sl, "_call", call)
    monkeypatch.setattr(sl.LwtPaths, "from_env", classmethod(lambda cls: paths))     # the test's registry, not ours
    assert sl.run(paths, A)["status"] == "complete"                       # its disposition leaves ZS-2 pending
    (pe / f"{A}.resolutions.csv").write_text("challenge_id,decision,reason\n"
                                             "ZS-2,accept-other-label,both checkers find the sibling contained\n")
    _applicability(paths, A, {})                                          # no standing drop
    assert sl.disposition(paths, [A], final=True) == 0
    reviewed, final = pe / f"{A}.labels.csv", sl.folder(paths) / "final.json"

    def zs2() -> dict:
        with reviewed.open(newline="") as f:
            return next(r for r in csv.DictReader(f) if r["challenge_id"] == "ZS-2")
    assert (zs2()["label_status"], zs2()["label_strict"]) == ("accepted", "target_negative")
    assert zs2()["basis"].startswith("operator-resolved: accept-other-label")
    assert json.loads(final.read_text())["sets"][A]["labels_sha256"] == file_sha256(reviewed)
    assert sl.ready(paths, [A]) == {}

    def files() -> dict:
        return {p: p.read_bytes() for d in (pe, sl.folder(paths)) for p in sorted(d.rglob("*")) if p.is_file()}
    before = files()
    bundle = paths.data / "bundle"
    bundle.mkdir()
    (bundle / "targets.json").write_text(json.dumps([{"target": A, "cve": A}]))
    calls.clear()
    capsys.readouterr()
    assert sl.main(["disposition", "--bundle", str(bundle), "--show-disagreements"]) == 0
    assert [c[2:] for c in calls] == [["--cve", A, "--show-disagreements"]]
    assert files() == before and zs2()["label_status"] == "accepted" and sl.ready(paths, [A]) == {}
    out = capsys.readouterr().out
    assert "a preview: nothing written" in out and "- ZS-2 (T00): pending: unresolved disagreement" in out
    assert label_disposition.main(["--cve", A], root=pe, challenges=root, roles={A: "course_holdout"}) == 0
    assert zs2()["label_status"] == "pending"                             # rewritten without the resolutions
    with pytest.raises(SystemExit, match=rf"reviewed label files of \['{A}'\] changed after the final disposition"):
        sl.ready(paths, [A])
    assert sl.disposition(paths, [A], final=True) == 0 and sl.ready(paths, [A]) == {}
    assert zs2()["label_status"] == "accepted"


def test_a_resumable_builder_stop_keeps_the_final_disposition_and_the_scoring_pending(world):
    """S6-LB-012, the reviewer's case: the builder exits 75 on a scheduled subject. The chain is "stopped", not
    unavailable; the final disposition refuses and writes nothing, and the scoring is refused, until the builder
    resumes and the chain completes."""
    paths, _, fail = world
    fail[BUILDER] = sl.RESUMABLE
    assert sl.run(paths, A)["status"] == "stopped"
    for refused in (lambda: sl.disposition(paths, [A], final=True), lambda: sl.ready(paths, [A])):
        with pytest.raises(SystemExit, match="stopped, resumable"):
            refused()
    assert not (paths.data / "data/stage6/labels/final.json").exists()
    del fail[BUILDER]
    assert sl.run(paths, A, "builder")["status"] == "complete"
    assert sl.disposition(paths, [A], final=True) == 0 and sl.ready(paths, [A]) == {}


def test_a_rate_limited_twin_check_stops_the_chain_and_resumes_only_the_twins(world):
    """Review S6-PL-003, round 4, the reviewer's case: the Opus checker finished the ordinary manifest and hit a rate
    limit on the twins (lwt.label_check's exit 75). The chain is "stopped"; the guard keeps §7 and the scoring closed;
    the resume reruns only the twin manifest's check, then the disposition; then the final disposition runs."""
    paths, calls, fail = world
    fail[("lwt.label_check", f"{A}.twins")] = sl.RESUMABLE
    rec = sl.run(paths, A)
    assert (rec["status"], rec["stop"]["step"], rec["stop"]["exit"]) == ("stopped", "opus", 75)
    assert rec["stop"]["why"].startswith(f"stopped, resumable: lwt.label_check {A}.twins did not end cleanly")
    assert [c[-1] for c in calls if "lwt.label_check" in c] == [A, f"{A}.twins"]
    _publish(paths, A, f"{A}.twins")
    _applicability(paths, A, {})
    for refused in (lambda: sl.guard(paths, [A]), lambda: sl.agreement(paths, [A]), lambda: sl.drops(paths, [A]),
                    lambda: sl.disposition(paths, [A], show=True), lambda: sl.disposition(paths, [A], final=True),
                    lambda: sl.ready(paths, [A])):
        with pytest.raises(SystemExit, match="stopped, resumable"):
            refused()
    assert sl.main(["status", "--cve", A]) == 1 and not (paths.data / "data/stage6/labels/final.json").exists()
    del fail[("lwt.label_check", f"{A}.twins")]
    calls.clear()
    rec = sl.run(paths, A, "opus")
    assert [(_script(c), c[3:]) for c in calls] == [("lwt.label_check", [f"{A}.twins"]),     # not the ordinary one
                                                   ("scripts/label_disposition.py", [A]),
                                                   ("scripts/label_disposition.py", [A, "--twins"])]
    assert rec["status"] == "complete" and rec["steps"][0] == {
        "step": "opus", "command": [sys.executable, "-m", "lwt.label_check", A], "exit": 0,
        "skipped": "finished before the resume"}
    assert sl.disposition(paths, [A], final=True) == 0 and sl.ready(paths, [A]) == {}


def test_a_resume_killed_before_it_ended_keeps_the_manifest_check_that_had_finished(world, monkeypatch):
    """Review S6-PL-003, round 5, the reviewer's double interruption: the twins' check stops with exit 75; its resume
    is killed while it reruns that check. The resumed marker already holds the ordinary manifest's earlier success, so
    the next resume again reruns only the twins' check."""
    paths, calls, fail = world
    fail[("lwt.label_check", f"{A}.twins")] = sl.RESUMABLE
    assert sl.run(paths, A)["stop"]["step"] == "opus"
    del fail[("lwt.label_check", f"{A}.twins")]
    world_call = sl._call

    class Killed(BaseException):
        """The resumed supervisor's process dies during the twins' check."""

    def killed(cmd):
        calls.append(cmd)
        if "lwt.label_check" in cmd:
            raise Killed
        return 0
    monkeypatch.setattr(sl, "_call", killed)
    with pytest.raises(Killed):
        sl.run(paths, A, "opus")
    path = paths.data / "data/stage6/labels" / f"{A}.json"
    marker = json.loads(path.read_text())
    assert marker["status"] == "running" and marker["steps"] == [{
        "step": "opus", "command": [sys.executable, "-m", "lwt.label_check", A], "exit": 0,
        "skipped": "finished before the resume"}]
    gone = subprocess.Popen([sys.executable, "-c", "pass"])
    gone.wait()
    path.write_text(json.dumps({**marker, "pid": gone.pid}))             # its process is gone
    monkeypatch.setattr(sl, "_call", world_call)
    calls.clear()
    rec = sl.run(paths, A, "opus")
    assert [c[-1] for c in calls if "lwt.label_check" in c] == [f"{A}.twins"] and rec["status"] == "complete"


def test_a_resume_stopped_right_after_its_first_marker_keeps_the_manifest_check_that_had_finished(world, monkeypatch):
    """Review S6-PL-003, round 6, the reviewer's case: the resume of the twins' check is stopped right after its first
    marker write, before any command. That marker already holds the ordinary manifest's earlier success, so the next
    resume reruns only the twins' check."""
    paths, calls, fail = world
    fail[("lwt.label_check", f"{A}.twins")] = sl.RESUMABLE
    assert sl.run(paths, A)["stop"]["step"] == "opus"
    del fail[("lwt.label_check", f"{A}.twins")]
    publish = sl._publish

    class Killed(BaseException):
        """The resumed supervisor's process dies right after its first marker write."""

    def first_write_then_killed(path, data):
        publish(path, data)
        raise Killed
    monkeypatch.setattr(sl, "_publish", first_write_then_killed)
    calls.clear()
    with pytest.raises(Killed):
        sl.run(paths, A, "opus")
    assert calls == []                                                   # nothing ran
    path = paths.data / "data/stage6/labels" / f"{A}.json"
    marker = json.loads(path.read_text())
    assert (marker["status"], marker["current"]) == ("running", "opus") and marker["steps"] == [{
        "step": "opus", "command": [sys.executable, "-m", "lwt.label_check", A], "exit": 0,
        "skipped": "finished before the resume"}]
    gone = subprocess.Popen([sys.executable, "-c", "pass"])
    gone.wait()
    path.write_text(json.dumps({**marker, "pid": gone.pid}))             # its process is gone
    monkeypatch.setattr(sl, "_publish", publish)
    rec = sl.run(paths, A, "opus")
    assert [c[-1] for c in calls if "lwt.label_check" in c] == [f"{A}.twins"] and rec["status"] == "complete"


def test_an_operator_stop_ends_the_chain_stopped_once_its_step_has_exited(world, operator_stop, monkeypatch):
    """Review S6-PL-015: SIGTERM to the chain's group sets the stop in each process. The running step's workers stop
    and exit (here: killed), the chain starts nothing more, and its marker says "stopped" at that step, never
    "running" after its process is gone, nor "unavailable"."""
    paths, calls, fail = world
    signal = [True]

    def call(cmd):
        calls.append(cmd)
        if "lwt.label_check" in cmd and f"{A}.twins" in cmd and signal:
            signal.clear()
            operator_stop.set()                   # the signal arrives while the twin check runs, once
            return -15
        return 0
    monkeypatch.setattr(sl, "_call", call)
    rec = sl.run(paths, A)
    assert (rec["status"], rec["stop"]["step"]) == ("stopped", "opus") and "the operator stopped" in rec["stop"]["why"]
    assert not any("label_disposition" in c[1] for c in calls if c[0] == sys.executable)   # nothing after it started
    operator_stop.clear()
    calls.clear()
    assert sl.run(paths, A, "opus")["status"] == "complete" and calls[0][-1] == f"{A}.twins"


def test_the_opus_checker_exits_resumable_for_a_window_that_did_not_end_cleanly_or_a_stop(tmp_path, monkeypatch,
                                                                                         operator_stop):
    """lwt.label_check's exit codes, which the chain reads: 0 accepted; 75 for a rate limit, the budget, a CLI or
    clean-harness failure, or the operator's stop (no run starts after it); 1 for an answer that was not accepted."""
    from lwt import label_check
    from lwt.process import Stopped
    monkeypatch.setattr(LwtPaths, "from_env", classmethod(lambda cls: LwtPaths(repo=tmp_path / "repo",
                                                                               data=tmp_path / "data")))
    monkeypatch.setattr(label_check, "Ledger", lambda path: None)
    monkeypatch.setattr(label_check, "load_cli_pins", lambda paths: {})
    outcomes, seen = {}, []

    def check(paths, cve, *, ledger, pins):
        seen.append(cve)
        if outcomes[cve] == "stop":
            raise Stopped("claude stopped; its process group is gone")
        error_kind, accepted = outcomes[cve]
        return {"cve": cve, "run_id": "r", "accepted": accepted, "error_kind": error_kind, "answer_problems": [],
                "duration_s": 1}
    monkeypatch.setattr(label_check, "check", check)
    for given, code in (({A: (None, True)}, 0), ({A: ("rate_limited", False)}, 75), ({A: ("budget", False)}, 75),
                        ({A: ("harness", False)}, 75), ({A: ("isolation_violation", False)}, 75),
                        ({A: (None, False)}, 1), ({A: (None, False), B: ("rate_limited", False)}, 1)):
        outcomes.clear()
        outcomes.update(given)
        assert label_check.main(list(given)) == code, given
    outcomes.clear()
    outcomes.update({A: "stop", B: (None, True)})
    seen.clear()
    assert label_check.main([A, B]) == 75 and seen == [A]               # nothing starts after the stop
    operator_stop.set()
    seen.clear()
    assert label_check.main([B]) == 75 and seen == []


def _journal(paths, stamp: str, run_id: str) -> None:
    """A label-builder run record of A, as the builder names and writes it (only its run id is read)."""
    path = paths.private_evaluation / "label-builder" / A / f"{stamp}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"run_id": run_id, "status": "running"}))


def _unavailable_at_the_builder(paths, fail):
    fail[BUILDER] = 1
    _journal(paths, "20261123-150000", "b-failed")
    outcome = paths.private_evaluation / "label-builder" / A / "outcome.json"
    outcome.write_text(json.dumps({"cve": A, "run_id": "b-failed", "outcome": "unavailable",
                                   "why": "the spec failed the checks after 2 window(s): variants"}))
    return sl.run(paths, A)


RERUN = {"decision": "D-073", "failed_run": "b-failed", "outcome": f"label-builder/{A}/history/outcome.b-failed.json"}


def test_the_operators_decision_reruns_a_chain_unavailable_at_the_builder(world, monkeypatch):    # amendment 3
    """mpxj's chain ended unavailable at the builder. Only the operator's decision reruns it: the old marker goes into
    the new one's history, the builder starts one fresh run (--new-run-after-failed), and the chain goes on."""
    paths, calls, fail = world
    old = _unavailable_at_the_builder(paths, fail)
    assert old["status"] == "unavailable" and len(calls) == 1
    with pytest.raises(SystemExit, match="and alone"):
        sl.run(paths, A, "builder", rerun_builder="D-073")            # never with --from
    del fail[BUILDER]
    monkeypatch.setattr(sl.LwtPaths, "from_env", classmethod(lambda cls: paths))     # the test's registry, not ours
    assert sl.main(["run", "--cve", A, "--rerun-builder", "D-073"]) == 0
    assert calls[1] == [sys.executable, "scripts/stage6_label_builder.py", "--cve", A, "--new-run-after-failed",
                        "D-073"]
    assert [_script(c) for c in calls[2:]] == [
        "scripts/prepare_challenges.py", "scripts/prepare_twins.py", "scripts/label_review.sh",
        "scripts/label_review.sh", "lwt.label_check", "lwt.label_check", "scripts/label_disposition.py",
        "scripts/label_disposition.py"]                               # the chain goes on as usual
    marker = json.loads((paths.data / "data/stage6/labels" / f"{A}.json").read_text())
    assert (marker["status"], marker["from"], marker["rerun_builder"]) == ("complete", "builder", RERUN)  # S6-A3-004
    assert marker["earlier"] == [{k: v for k, v in old.items() if k != "earlier"}]      # the old marker, kept
    with pytest.raises(SystemExit, match="only a chain that is unavailable at the builder step"):
        sl.run(paths, A, rerun_builder="D-074")                       # complete: never again


def test_a_builder_rerun_is_refused_unless_the_chain_is_unavailable_at_the_builder(world):    # amendment 3
    paths, calls, fail = world
    with pytest.raises(SystemExit, match="its chain is not run"):
        sl.run(paths, A, rerun_builder="D-073")                       # never run
    fail[BUILDER] = sl.RESUMABLE
    sl.run(paths, A)
    with pytest.raises(SystemExit, match="its chain is stopped"):
        sl.run(paths, A, rerun_builder="D-073")                       # stopped at the builder: --from builder
    del fail[BUILDER]
    fail[("scripts/prepare_challenges.py",)] = 1
    assert sl.run(paths, B)["stop"]["step"] == "challenges"
    with pytest.raises(SystemExit, match="its chain is unavailable"):
        sl.run(paths, B, rerun_builder="D-073")                       # unavailable at a later step


def test_a_rerun_stopped_before_its_fresh_run_started_resumes_with_the_decision(world):    # S6-A3-002
    """A stop during the builder's start, before the fresh run's journal existed, had made `--from builder` run the
    builder without the decision: it found the failed run and exited 1, and the target became unavailable. The
    decision goes with the resume while the failed run is still the latest journal; once the fresh run's journal
    exists, the resume runs the builder without it, which resumes that run."""
    paths, calls, fail = world
    _unavailable_at_the_builder(paths, fail)
    fail[BUILDER] = sl.RESUMABLE                                      # stopped at the start: no new journal
    assert sl.run(paths, A, rerun_builder="D-073")["status"] == "stopped"
    sl.run(paths, A, "builder")
    assert calls[-1][-2:] == ["--new-run-after-failed", "D-073"]      # the fresh run has not started: the decision
    _journal(paths, "20261123-160000", "b-fresh")                     # now it has
    del fail[BUILDER]
    rec = sl.run(paths, A, "builder")
    assert calls[-9] == [sys.executable, "scripts/stage6_label_builder.py", "--cve", A]   # it resumes, as any run
    assert rec["status"] == "complete" and rec["rerun_builder"] == RERUN
