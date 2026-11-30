"""The Stage 6 switch records (protocol §3, every target alike since D-073's amendment 2; scripts/stage6_switch.py) on
synthetic manifests: nothing real is read."""

from __future__ import annotations

import importlib.util
import json
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace

import pytest

from lwt.challenges import SubjectSpec, challenge_id

CVE = "CVE-2022-26049"            # its id only: the manifests are synthetic, under tmp_path
REF = "    if (!f.getCanonicalPath().startsWith(d)) {\n      throw new IOException(\"out\");\n    }\n"
SPEC = SubjectSpec(cve=CVE, file="A.java", method="extract", vuln_anchor="    File f = new File(d, n);\n",
                   ref_check=REF, late_anchor="    write(f);\n",
                   checks={f: REF for f in ("STRICT", "T05", "T07", "T08", "T09")} | {
                       "T04": "    if (!H.isInside(d, f)) {\n      throw new IOException(\"out\");\n    }\n"},
                   reference_escapes=frozenset({"sibling"}), renames={}, module_root="",
                   helper_class=("H.java", "class H {}\n"),
                   other_value=("f.getCanonicalPath()", "c.getCanonicalPath()", ""))


def _switch():
    path = Path(__file__).parents[1] / "scripts" / "stage6_switch.py"
    spec = importlib.util.spec_from_file_location("stage6_switch", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _db(root: Path, name: str) -> str:
    (root / name / "db").mkdir(parents=True)
    (root / name / "LWT_DB.json").write_text("{}")
    return str(root / name / "db")


def _prepared(tmp_path, monkeypatch, *, drop=(), change=None, optional=(), spec=True, cve=CVE):
    """CVE's records with every required row built and judged "ok", but the families in DROP, and the OPTIONAL
    families' rows on the fixed base too; CHANGE: family -> fields that replace that row's. Without SPEC the
    evaluator's spec does not load. Another CVE's records go beside them, under the same data root."""
    import lwt.challenges
    if spec:
        monkeypatch.setitem(lwt.challenges.SUBJECTS, CVE, SPEC)
    data, mine = tmp_path / "data", "" if cve == CVE else f"{cve}-"
    (data / "data" / "subjects" / "manifests").mkdir(parents=True, exist_ok=True)
    (data / "data" / "subjects" / "manifests" / f"{cve}.json").write_text(json.dumps(
        {"vulnerable_db": _db(tmp_path, mine + "ref-v"), "fixed_db": _db(tmp_path, mine + "ref-f"),
         "published": READY}))
    root = data / "data" / "challenges"
    root.mkdir(parents=True, exist_ok=True)
    for name, families in (("dbs", ("T00", "T04", *optional)), ("twins.dbs", ("T07F", "T08F", "T09F", "T04B"))):
        rows = [{"challenge_id": challenge_id(cve, "fixed", f), "db": _db(tmp_path, mine + f),
                 "compile": {"status": "ok"}, "error_kind": None, "published": READY, **(change or {}).get(f, {})}
                for f in families if f not in drop]
        (root / f"{cve}.{name}.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))
    return SimpleNamespace(data=data, private_evaluation=tmp_path / "pe"), root


AT = datetime.fromisoformat("2026-11-27T12:00:00+08:00")
READY = "2026-11-27T11:30:00+08:00"             # when the drivers published the fixture's records


def test_all_required_rows_present_qualifies_the_target(tmp_path, monkeypatch):
    paths, _ = _prepared(tmp_path, monkeypatch, optional=("T05",))
    record = _switch().decide(paths, CVE, AT)
    assert (record["decision"], record["missing"]) == ("qualifies", []) and "switch_to" not in record
    assert len(record["required"]) == 8 and record["published"] is True
    assert [r["row"] for r in record["optional"]] == ["T05 on fixed"] and record["optional_failed"] == []
    assert set(record["manifests"]) == {"subject", "public", "dbs", "twins.public", "twins.dbs"}


@pytest.mark.parametrize("change,row,reason", [
    (dict(drop=("T08F",)), "T08F on fixed", "no database record"),
    (dict(change={"T04": {"compile": {"status": "unverified"}}}), "T04 on fixed", "compile verdict unverified"),
    (dict(change={"T09F": {"db": None, "error_kind": "generation", "error": "late anchor not found"}}),
     "T09F on fixed", "could not be generated: late anchor not found"),
    (dict(change={"T07F": {"compile": {"status": "new"}, "db": None, "error_kind": "build"}}), "T07F on fixed",
     "compile verdict new"),
    (dict(change={"T00": {"compile": None}}), "T00 on fixed", "no compile verdict recorded"),
])
def test_a_missing_required_row_does_not_qualify_and_names_no_replacement(tmp_path, monkeypatch, change, row, reason):
    paths, _ = _prepared(tmp_path, monkeypatch, **change)
    record = _switch().decide(paths, CVE, AT)
    assert record["decision"] == "does not qualify" and "switch_to" not in record      # D-073: no target replaces it
    (missing,) = record["missing"]
    assert missing["row"] == row and missing["why"][0] == reason


def test_a_reference_database_whose_cache_entry_is_gone_does_not_qualify(tmp_path, monkeypatch):
    paths, _ = _prepared(tmp_path, monkeypatch)
    (tmp_path / "ref-f" / "LWT_DB.json").unlink()
    record = _switch().decide(paths, CVE, AT)
    assert record["decision"] == "does not qualify" and [r["row"] for r in record["missing"]] == ["reference fixed"]


@pytest.mark.parametrize("writer", ["challenges", "twins"])
def test_a_preparation_marker_means_not_published_and_does_not_qualify(tmp_path, monkeypatch, writer):
    from lwt.challenges import preparing
    paths, root = _prepared(tmp_path, monkeypatch)
    preparing(root, CVE, writer).write_text("{}")             # either writer's (review S6-SCORE-015)
    record = _switch().decide(paths, CVE, AT)
    assert record["decision"] == "does not qualify" and record["published"] is False and len(record["missing"]) == 8
    assert record["missing"][0]["why"][0].startswith("not published")


def test_the_command_writes_its_record_and_one_line(tmp_path, monkeypatch, capsys):
    switch = _switch()
    paths, _ = _prepared(tmp_path, monkeypatch, drop=("T04B",))
    monkeypatch.setattr(switch, "LwtPaths", SimpleNamespace(from_env=lambda: paths))
    assert switch.main(["--cve", CVE, "--at", "2026-11-27T12:00:00+08:00"]) == 0
    out = capsys.readouterr().out.strip()
    assert out.count("\n") == 0 and out.startswith(f"{CVE}: does not qualify; required rows missing: 1 of 8")
    record = json.loads((paths.data / "data" / "stage6" / "switch" / f"{CVE}-20261127T120000.json").read_text())
    assert record["decision"] == "does not qualify" and record["missing"][0]["row"] == "T04B on fixed"


def test_every_target_named_gets_its_own_record_and_line_decided_on_its_own_rows(tmp_path, monkeypatch, capsys):
    """D-073, amendment 2: one command at the cutoff for every scheduled target. goomph lacks T04B and does not qualify;
    karaf qualifies on its own rows, whatever goomph's; mpxj, with nothing published, does not qualify."""
    switch = _switch()
    karaf, mpxj = "CVE-2022-22932", "CVE-2020-35460"                  # their ids only: nothing of theirs is read
    paths, _ = _prepared(tmp_path, monkeypatch, drop=("T04B",))
    _prepared(tmp_path, monkeypatch, cve=karaf)
    monkeypatch.setattr(switch, "LwtPaths", SimpleNamespace(from_env=lambda: paths))
    assert switch.main(["--cve", mpxj, "--cve", CVE, "--cve", karaf, "--at", "2026-11-27T12:00:00+08:00"]) == 0
    lines = capsys.readouterr().out.strip().splitlines()
    assert [line.split(";")[0] for line in lines] == [f"{mpxj}: does not qualify", f"{CVE}: does not qualify",
                                                      f"{karaf}: qualifies"]
    folder = paths.data / "data" / "stage6" / "switch"
    records = {c: json.loads((folder / f"{c}-20261127T120000.json").read_text()) for c in (mpxj, CVE, karaf)}
    assert [len(records[c]["missing"]) for c in (mpxj, CVE, karaf)] == [8, 1, 0]
    assert all(r["at"] == "2026-11-27T12:00:00+08:00" and "switch_to" not in r for r in records.values())


def test_a_cutoff_named_as_the_runbook_names_it_gives_the_record_the_assembly_reads(tmp_path, monkeypatch, capsys):
    """D-074: §3 names the cutoff as CUTOFF=YYYYmmddTHHMMSS (Singapore time) and passes --at "$CUTOFF"; the record is
    $D/switch/<CVE>-$CUTOFF.json, the path §5 gives assemble, and states that instant."""
    switch = _switch()
    paths, _ = _prepared(tmp_path, monkeypatch)
    monkeypatch.setattr(switch, "LwtPaths", SimpleNamespace(from_env=lambda: paths))
    assert switch.main(["--cve", CVE, "--at", "20261127T113500"]) == 0           # after the rows, before Friday noon
    record = json.loads((paths.data / "data" / "stage6" / "switch" / f"{CVE}-20261127T113500.json").read_text())
    assert (record["at"], record["decision"]) == ("2026-11-27T11:35:00+08:00", "qualifies")


def test_the_decision_and_the_optional_failures_never_depend_on_the_evaluator_spec(tmp_path, monkeypatch):
    """Review S6-SCORE-016: optional rows come from the published records; the spec, when it loads, only names them."""
    failed = {"T05": {"db": None, "error_kind": "generation", "error": "anchor not found"}}
    paths, _ = _prepared(tmp_path, monkeypatch, optional=("T05",), change=failed, spec=False)
    cid = challenge_id(CVE, "fixed", "T05")
    record = _switch().decide(paths, CVE, AT)
    assert (record["decision"], record["optional_failed"]) == ("qualifies", [cid]) and "no spec" in record[
        "optional_note"]
    (paths.private_evaluation / "specs").mkdir(parents=True)
    (paths.private_evaluation / "specs" / f"{CVE}.py").write_text("SPEC = SubjectSpec(\n")      # unfinished
    assert _switch().decide(paths, CVE, AT)["optional_failed"] == [cid]
    nothing = SimpleNamespace(data=tmp_path / "nothing", private_evaluation=paths.private_evaluation)
    record = _switch().decide(nothing, CVE, AT)                          # nothing built, a spec that does not parse
    assert record["decision"] == "does not qualify" and len(record["missing"]) == 8 and "SyntaxError" in record[
        "optional_note"]


def test_a_repeat_for_a_decided_cutoff_returns_its_saved_decision(tmp_path, monkeypatch, capsys):
    """Review S6-SCORE-014: T04B is published after the cutoff was decided; repeating that cutoff changes nothing."""
    switch = _switch()
    paths, root = _prepared(tmp_path, monkeypatch, drop=("T04B",))
    monkeypatch.setattr(switch, "LwtPaths", SimpleNamespace(from_env=lambda: paths))
    args = ["--cve", CVE, "--at", "2026-11-27T12:00:00+08:00"]
    assert switch.main(args) == 0
    out = paths.data / "data" / "stage6" / "switch" / f"{CVE}-20261127T120000.json"
    first = out.read_text()
    assert json.loads(first)["at"] == "2026-11-27T12:00:00+08:00" != json.loads(first)["observed"]
    twins = root / f"{CVE}.twins.dbs.jsonl"
    twins.write_text(twins.read_text() + json.dumps({"challenge_id": challenge_id(CVE, "fixed", "T04B"), "db": _db(
        tmp_path, "T04B"), "compile": {"status": "ok"}, "error_kind": None,
        "published": "2026-11-27T12:01:00+08:00"}) + "\n")
    later = datetime.fromisoformat("2026-11-27T12:05:00+08:00")
    assert switch.decide(paths, CVE, later)["decision"] == "qualifies"  # the records now qualify it ...
    capsys.readouterr()
    monkeypatch.setattr(switch, "decide", lambda *a: pytest.fail("a decided cutoff reads no current record"))
    for at in ("2026-11-27T12:00:00+08:00", "2026-11-27T04:00:00Z", "2026-11-27T12:00:00"):   # one instant, spelled
        assert switch.main(["--cve", CVE, "--at", at]) == 0                                      # three ways
        printed = capsys.readouterr().out
        assert printed.startswith(f"{CVE}: does not qualify;") and "unchanged" in printed       # ... its decision
    assert out.read_text() == first and len(list(out.parent.iterdir())) == 1                      # stands


def test_a_record_from_before_the_observation_time_replays_without_it(tmp_path, monkeypatch, capsys):
    """Review S6-SCORE-014, round 6: a cutoff recorded by the earlier writer, whose records lack "observed"."""
    switch = _switch()
    paths, _ = _prepared(tmp_path, monkeypatch)
    monkeypatch.setattr(switch, "LwtPaths", SimpleNamespace(from_env=lambda: paths))
    out = paths.data / "data" / "stage6" / "switch" / f"{CVE}-20261127T120000.json"
    out.parent.mkdir(parents=True)
    old = {k: v for k, v in switch.decide(paths, CVE, AT).items() if k != "observed"}
    out.write_text(json.dumps({**old, "decision": "does not qualify"}))
    assert switch.main(["--cve", CVE, "--at", "2026-11-27T12:00:00+08:00"]) == 0
    printed = capsys.readouterr().out
    assert printed.startswith(f"{CVE}: does not qualify;")
    assert "the decision recorded for this cutoff, unchanged" in printed


def test_a_cutoff_saved_under_another_name_for_the_same_instant_is_replayed(tmp_path, monkeypatch, capsys):
    """Review S6-SCORE-014, round 7: an earlier writer named the 04:00Z cutoff's record in UTC; the same instant given
    in Singapore time finds it rather than deciding again."""
    switch = _switch()
    paths, _ = _prepared(tmp_path, monkeypatch)
    monkeypatch.setattr(switch, "LwtPaths", SimpleNamespace(from_env=lambda: paths))
    folder = paths.data / "data" / "stage6" / "switch"
    folder.mkdir(parents=True)
    old = folder / f"{CVE}-20261127T040000.json"
    old.write_text(json.dumps({**switch.decide(paths, CVE, AT), "at": "2026-11-27T04:00:00+00:00",
                               "decision": "does not qualify"}))
    monkeypatch.setattr(switch, "decide", lambda *a: pytest.fail("a decided cutoff reads no current record"))
    assert switch.main(["--cve", CVE, "--at", "2026-11-27T12:00:00+08:00"]) == 0
    printed = capsys.readouterr().out
    assert printed.startswith(f"{CVE}: does not qualify;") and str(old) in printed and "unchanged" in printed
    assert [p.name for p in folder.iterdir()] == [old.name]


def test_a_late_first_decision_counts_only_the_rows_published_by_the_cutoff(tmp_path, monkeypatch, capsys):
    """Review S6-PL-004: the twin manifest was published at 12:01; the first decision for the 12:00 cutoff is taken
    at 12:02. Only what was published at or before the cutoff counts, by each row's recorded publication time."""
    switch = _switch()
    paths, root = _prepared(tmp_path, monkeypatch)
    twins = root / f"{CVE}.twins.dbs.jsonl"
    twins.write_text(twins.read_text().replace(READY, "2026-11-27T12:01:00+08:00"))
    record = switch.decide(paths, CVE, AT)
    assert record["decision"] == "does not qualify" and [r["row"] for r in record["missing"]] == [
        "T07F on fixed", "T08F on fixed", "T09F on fixed", "T04B on fixed"]
    assert record["missing"][0]["why"] == ["published after the cutoff (2026-11-27T12:01:00+08:00)"]
    assert switch.decide(paths, CVE, datetime.fromisoformat("2026-11-27T12:05:00+08:00"))["decision"] == "qualifies"


def test_a_preparation_begun_after_the_cutoff_leaves_the_decision_to_the_rows_times(tmp_path, monkeypatch):
    """A marker started after the cutoff did not exist at it; one started before, or with no start time, did."""
    from lwt.challenges import preparing
    switch = _switch()
    paths, root = _prepared(tmp_path, monkeypatch)
    marker = preparing(root, CVE, "twins")
    marker.write_text(json.dumps({"started": "2026-11-27T12:30:00"}))           # Singapore time, as the drivers write
    assert switch.decide(paths, CVE, AT)["decision"] == "qualifies"
    marker.write_text(json.dumps({"started": "2026-11-27T11:59:00"}))
    assert switch.decide(paths, CVE, AT)["decision"] == "does not qualify"


def test_a_row_without_a_recorded_time_is_ready_when_its_database_was_built_before_the_cutoff(tmp_path, monkeypatch):
    """Records from before the drivers wrote `published`: the database's creation time is the generation record."""
    switch = _switch()
    paths, root = _prepared(tmp_path, monkeypatch)
    dbs = root / f"{CVE}.dbs.jsonl"
    rows = [json.loads(line) for line in dbs.read_text().splitlines()]
    for r, built in zip(rows, ("2026-11-27T03:00:00Z", "2026-11-27T05:00:00Z")):      # 11:00 and 13:00 in Singapore
        del r["published"]
        (Path(r["db"]) / "codeql-database.yml").write_text(f"creationMetadata:\n  creationTime: {built}\n")
    dbs.write_text("".join(json.dumps(r) + "\n" for r in rows))
    record = switch.decide(paths, CVE, AT)
    assert [(r["row"], r["why"]) for r in record["missing"]] == [
        ("T04 on fixed", ["published after the cutoff (2026-11-27T13:00:00+08:00)"])]

