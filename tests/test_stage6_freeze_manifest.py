"""scripts/stage6_freeze_manifest.py: the Stage 6 freeze manifest and the record before hidden scoring (protocol §7)."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from lwt import evaluate
from lwt.config import REPO_ROOT, LwtPaths

fm = evaluate.script("stage6_freeze_manifest")
SCRIPT = REPO_ROOT / "scripts" / "stage6_freeze_manifest.py"


def held_out() -> list[str]:
    split = yaml.safe_load((REPO_ROOT / "configs" / "split.yaml").read_text())["subjects"]
    return sorted(c for c, s in split.items() if s["role"].endswith("holdout"))


def test_sections_are_hashed_by_heading():
    s = fm.sections("intro\n## 1. Claim\ntext\n## 2. Method\nmore\n")
    assert list(s) == ["1. Claim", "2. Method"] and s["1. Claim"] != s["2. Method"]


def test_pins_hash_by_path_list_missing_and_never_open_a_skipped_subjects_file(tmp_path):
    repo, data = tmp_path / "repo", tmp_path / "data"
    (repo / "a").mkdir(parents=True)
    (repo / "a" / "x.txt").write_text("x")
    (data / "runs" / "t-CVE-2000-0001-r").mkdir(parents=True)
    (data / "runs" / "t-CVE-2000-0001-r" / "secret.txt").write_text("held out")
    pins = fm.Pins(LwtPaths(repo=repo, data=data), repo, frozenset({"CVE-2000-0001"}))
    it = pins.item("thing", "what §7 names")

    def pin() -> None:
        pins.file(it, repo / "a" / "x.txt")
        pins.file(it, repo / "a" / "gone.txt")
        pins.tree(it, data / "runs" / "t-CVE-2000-0001-r")
    _, opened = evaluate.opened_by(pin)
    assert it["files"] == {"a/x.txt": "2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881"}
    assert it["missing"] == ["a/gone.txt: not found"]
    assert it["skipped"] == ["$LWT_DATA_ROOT/runs/t-CVE-2000-0001-r (names CVE-2000-0001: not opened)"]
    assert not [p for p in opened if "CVE-2000-0001" in str(p)]


def test_protected_files_are_never_opened(tmp_path):
    """The audit hook refuses an open under the evaluator registry, a subject's source, a variant's tree or a
    database (run in a subprocess: an audit hook stays for its process)."""
    code = f"""
import sys
from pathlib import Path
sys.path.insert(0, {str(REPO_ROOT / 'scripts')!r})
import stage6_freeze_manifest as fm
from lwt.config import LwtPaths
repo, data = Path({str(tmp_path / 'repo')!r}), Path({str(tmp_path / 'data')!r})
files = [repo / "private_evaluation" / "specs" / "CVE-2000-0001.py", data / "data" / "subjects" / "src" / "CVE" / "A.java",
         data / "data" / "challenges" / "ZS-1" / "src" / "B.java", data / "cache" / "codeql-dbs" / "k" / "LWT_DB.json",
         data / "data" / "challenges" / "CVE-2000-0001.public.jsonl"]
for f in files:
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text("x")
fm.protect(LwtPaths(repo=repo, data=data))
for f in files:
    try:
        f.read_bytes()
        print("read", f.name)
    except PermissionError:
        print("refused", f.name)
"""
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True).stdout.split("\n")
    assert out[:5] == ["refused CVE-2000-0001.py", "refused A.java", "refused B.java", "refused LWT_DB.json",
                       "read CVE-2000-0001.public.jsonl"]


def test_the_dry_runs_on_this_machine(data_root, tmp_path):
    """The freeze manifest and the record before hidden scoring, dry, on the current Stage 6 state: both fits check
    out and their ledger totals agree, and each record pins what it opened (its audit)."""
    if not (data_root / "data" / "stage6" / "library" / "main" / "fits.jsonl").is_file():
        pytest.skip("no frozen library fits on this machine")
    skips = [x for c in held_out() for x in ("--skip", c)]
    subprocess.run([sys.executable, str(SCRIPT), "--dry-run", *skips, "--out", str(tmp_path)], check=True,
                   capture_output=True)
    body = json.loads((tmp_path / "freeze_manifest.dryrun.json").read_text())
    items = {it["item"]: it for it in body["items"]}
    assert body["dry_run"] and body["audit"]["opened_not_pinned"] == []
    assert items["library fits"]["missing"] == []
    assert all(f["recorded_tokens"] == f["ledger_tokens"] and not f["problems"]
               for f in items["library fits"]["values"]["fits"].values())
    assert [d["draw"] for d in items["draw-to-fit mapping"]["values"]["draws"]] == [1, 2]
    assert items["approval"]["missing"] == ["no approval time (a dry run)"]
    generator = items["components"]["values"]["table_generator"]          # D-069: report@a30f14e, with --bundle
    assert generator["commit"].startswith("a30f14e") and "--bundle" in generator["command"]
    assert not items["components"]["missing"] and "src/lwt/stage6_labels.py" in items["components"]["files"]
    assert not (tmp_path / "freeze_manifest.json").exists()                # a dry run never writes the real record
    run = data_root / "data" / "stage6" / "dryrun-integrated-zip4j"
    if (run / "export").is_dir():
        subprocess.run([sys.executable, str(SCRIPT), "--pre-scoring", "--dry-run", "--bundle", str(run / "export"),
                        "--schedule", run.name, *skips, "--out", str(tmp_path)], check=True, capture_output=True)
        record = json.loads((tmp_path / "pre_scoring_record.dryrun.json").read_text())
        items = {it["item"]: it for it in record["items"]}
        assert record["audit"]["opened_not_pinned"] == []
        assert items[f"schedule {run.name}"]["values"]["query_packs"] >= 7 and not items[f"schedule {run.name}"]["missing"]
        assert any("no assembled export" in m for m in items["assembled export"]["missing"])     # a dry run's bundle


def test_the_freeze_needs_an_approval_time_unless_dry():
    out = subprocess.run([sys.executable, str(SCRIPT)], capture_output=True, text=True)
    assert out.returncode == 2 and "--approved-at" in out.stderr


def _amendments(tmp_path: Path, data: Path, *, verdicts=("fail", "pass"), commit: str = "HEAD",
                decision: str = "## D-073: amended\n- the text\n\n## D-074: moved\n- the cutoff\n") -> list[str]:
    """A decision log with D-073 and D-074, a list naming both decisions and one amendment reviewed at COMMIT (resolved
    here) in rounds with VERDICTS, and those rounds' records under DATA/reviews; the record's options that name them."""
    resolved = subprocess.run(["git", "-C", str(REPO_ROOT), "rev-parse", commit], capture_output=True, text=True)
    folders = [f"code-amend1-r{k}" for k in range(1, len(verdicts) + 1)]
    for folder, verdict in zip(folders, verdicts):
        (data / "reviews" / folder).mkdir(parents=True)
        (data / "reviews" / folder / "prompt.md").write_text("review this\n")
        (data / "reviews" / folder / "launch-m.json").write_text("{}")
        (data / "reviews" / folder / "review-m.json").write_text(json.dumps({"verdict": verdict, "findings": []}))
    (tmp_path / "DECISIONS.md").write_text("# Decisions\n\n## D-072: before\n\n" + decision)
    (tmp_path / "amendments.yaml").write_text(json.dumps({"decisions": ["D-073", "D-074"], "amendments": [
        {"amendment": 1, "what": "x", "commit": resolved.stdout.strip() or commit, "reviews": folders}]}))
    return ["--amendments", str(tmp_path / "amendments.yaml"), "--decision-log", str(tmp_path / "DECISIONS.md")]


def test_the_record_before_scoring_pins_the_amendments_their_reviews_and_the_decision(tmp_path):
    """Review S6-A2-004: D-073's section of the decision log, each amendment's reviewed commit (resolved in this
    checkout) and each review round's prompt, launch record and review are pinned. An amendment is missing until its
    last round passed and the checkout holds its commit; a decision log without the decision's section is named."""
    data = tmp_path / "data"
    env = {**__import__("os").environ, "LWT_DATA_ROOT": str(data)}

    def amendments(*args, **kw) -> dict:
        out = tmp_path / "out"
        subprocess.run([sys.executable, str(SCRIPT), "--pre-scoring", "--dry-run", "--out", str(out), *args],
                       check=True, capture_output=True, env=env)
        body = json.loads((out / "pre_scoring_record.dryrun.json").read_text())
        assert body["audit"]["opened_not_pinned"] == []
        return {it["item"]: it for it in body["items"]}["amendments"]
    it = amendments(*_amendments(tmp_path, data))
    head = subprocess.run(["git", "-C", str(REPO_ROOT), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    assert it["missing"] == []
    (row,) = it["values"]["amendments"]
    assert (row["commit"], row["in_checkout"]) == (head, True)
    assert row["reviews"] == {"code-amend1-r1": {"review-m.json": "fail"}, "code-amend1-r2": {"review-m.json": "pass"}}
    decided = it["values"]["decisions"]
    assert [(d, v["heading"], len(v["sha256"])) for d, v in decided.items()] == [("D-073", "D-073: amended", 64),
                                                                                 ("D-074", "D-074: moved", 64)]
    assert len([f for f in it["files"] if "/reviews/" in f]) == 6 and "DECISIONS.md" in " ".join(it["files"])
    for kw, why in ((dict(verdicts=("pass", "fail")), "its last review round has not passed"),
                    (dict(commit="0" * 40), "is not in this repository"),
                    (dict(decision="## D-074: moved\n"), "no D-073 section"),
                    (dict(decision="## D-073: amended\n"), "no D-074 section")):
        __import__("shutil").rmtree(data / "reviews")
        assert any(why in m for m in amendments(*_amendments(tmp_path, data, **kw))["missing"]), why


def test_the_record_before_scoring_pins_an_assembled_export(tmp_path):
    """An assembled export (docs/STAGE6_RUNBOOK.md §5) in a scratch data root: assembly.json, the bundle's draw records
    and schedule, the exported and superseded schedules (with a cut and the query packs), the three switch records
    (D-073, amendment 2), each checked against the hash assembly.json recorded; a changed file is named."""
    import hashlib
    data, stage6 = tmp_path / "data", tmp_path / "data" / "data" / "stage6"

    def write(path: Path, text: str) -> str:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        return hashlib.sha256(text.encode()).hexdigest()
    switch = {cve: write(stage6 / "switch" / f"{cve}-20261127T120000.json", json.dumps({"decision": decision}))
              for cve, decision in (("CVE-2000-0001", "qualifies"), ("CVE-2000-0002", "does not qualify"),
                                    ("CVE-2000-0003", "qualifies"))}
    for name, cve in (("s-primary", "CVE-2000-0001"), ("s-backup", "CVE-2000-0003"), ("s-second", "CVE-2000-0002")):
        write(stage6 / name / "schedule.json", json.dumps({"targets": [cve]}))
        write(stage6 / name / f"{cve}-d1" / "offer.json", "{}")
        write(stage6 / name / f"{cve}-d1" / "arms" / "learned" / "qlpack.yml", "name: q")
        write(stage6 / name / f"{cve}-d1" / "arms" / "learned" / "query.ql", "select 1")
    write(stage6 / "s-backup" / "cuts" / "d2.json", '{"draw": 2}')
    freeze = {n: write(stage6 / n / "freeze.json", f'{{"name": "{n}"}}') for n in ("s-primary", "s-backup")}
    bundle = stage6 / "export"
    hashes = {f: write(bundle / f, f"{f}\n") for f in ("draws.jsonl", "targets.json")}
    write(bundle / "assembly.json", json.dumps({
        "at": "2026-11-27T13:00:00+08:00", "bundle": hashes, "cut": [{"schedule": "s-backup", "draw": 2}],
        "cutoff": "2026-11-23T18:45:00+08:00", "cutoff_decision": "D-074",
        "switch": [{"path": str(stage6 / "switch" / f"{cve}-20261127T120000.json"), "sha256": h, "cve": cve,
                    "decision": json.loads((stage6 / "switch" / f"{cve}-20261127T120000.json").read_text())["decision"]}
                   for cve, h in switch.items()],
        "exported": [{"schedule": n, "target": c, "freeze_sha256": freeze[n]}
                     for n, c in (("s-primary", "CVE-2000-0001"), ("s-backup", "CVE-2000-0003"))],
        "matched_compute": "retained", "audit": {"superseded": [{"schedule": "s-second", "frozen": False,
                                                                "draws": [{"label": "d1", "tokens": 7}]}]}}))
    for cve in ("CVE-2000-0001", "CVE-2000-0003", "CVE-2000-0002"):           # the label chains' markers
        write(stage6 / "labels" / f"{cve}.json", '{"state": "complete"}')
    write(stage6 / "labels" / "final.json", '{"sets": []}')
    amended = _amendments(tmp_path, data)
    env = {**__import__("os").environ, "LWT_DATA_ROOT": str(data)}

    def record() -> dict:
        subprocess.run([sys.executable, str(SCRIPT), "--pre-scoring", "--dry-run", "--out", str(tmp_path / "out"),
                        *amended], check=True, capture_output=True, env=env)
        return json.loads((tmp_path / "out" / "pre_scoring_record.dryrun.json").read_text())
    body = record()
    items = {it["item"]: it for it in body["items"]}
    assert items["assembled export"]["values"].get("scoring_started") is None
    assert [i for i in items] == ["assembled export", "schedule s-primary", "schedule s-backup", "schedule s-second",
                                  "switch records", "label chains", "amendments"]
    assert len(items["label chains"]["files"]) == 4 and items["label chains"]["values"]["final"]
    assert [m for it in body["items"] for m in it["missing"]] == [] and body["audit"]["opened_not_pinned"] == []
    assert items["assembled export"]["values"]["matched_compute"] == "retained"
    assert [items["assembled export"]["values"][k] for k in ("cutoff", "cutoff_decision")] == [
        "2026-11-23T18:45:00+08:00", "D-074"]                                  # amendment 4
    assert [(s["cve"], s["decision"]) for s in items["assembled export"]["values"]["switch"]] == [
        ("CVE-2000-0001", "qualifies"), ("CVE-2000-0002", "does not qualify"), ("CVE-2000-0003", "qualifies")]
    assert items["schedule s-backup"]["values"]["cut"] == ["d2"]
    assert all(items[f"schedule {n}"]["values"]["query_packs"] == 1 for n in ("s-primary", "s-backup", "s-second"))
    second = items["schedule s-second"]                 # superseded and unfrozen: no freeze file expected (S6-PL-010)
    assert second["values"]["role"] == "superseded" and second["values"]["audit"]["draws"] == [{"label": "d1", "tokens": 7}]
    assert not any(f.endswith("s-second/freeze.json") for f in second["files"])
    write(stage6 / "s-backup" / "freeze.json", '{"name": "changed"}')
    write(stage6 / "switch" / "CVE-2000-0002-20261127T120000.json", '{"decision": "qualifies"}')      # rewritten
    assert record()["items"][0]["missing"] == ["s-backup's freeze.json: not the file assembly.json hashed",
                                               "CVE-2000-0002's switch record: not the file assembly.json hashed"]
    write(bundle / "predict.json", json.dumps({"unavailable": {"CVE-2000-0003": "no spec: x"}, "predictions": 0}))
    write(bundle / "decisions.json", json.dumps([{"target": "CVE-2000-0003", "cve": "CVE-2000-0003", "unavailable": None}]))
    write(bundle / "labels_final.json", '{"drops": {}, "item3_undecided": {}}')     # predict's copy of the record
    late = record()["items"][0]                          # predict.json pinned; checked against decisions.json
    assert any(f.endswith("export/labels_final.json") for f in late["files"])
    assert "$LWT_DATA_ROOT/data/data/stage6/export/predict.json" not in late["files"]
    assert any(f.endswith("export/predict.json") for f in late["files"])
    assert late["values"]["scoring_started"] == ["predict.json", "decisions.json"]
    assert any("CVE-2000-0003 was left out (no spec: x), but decisions.json decides CVE-2000-0003 as available" in m
               for m in late["missing"])
    (bundle / "predict.json").unlink()
    (bundle / "decisions.json").unlink()
    (stage6 / "labels" / "CVE-2000-0003.json").unlink()            # an exported target without its chain's marker
    assert {it["item"]: it["missing"] for it in record()["items"]}["label chains"] == [
        "$LWT_DATA_ROOT/data/stage6/labels/CVE-2000-0003.json: no label-chain marker for an exported target"]
    assembly = json.loads((bundle / "assembly.json").read_text())
    assembly["audit"]["superseded"][0]["frozen"] = True            # recorded frozen: its freeze file is expected
    write(bundle / "assembly.json", json.dumps(assembly))
    assert {it["item"]: it["missing"] for it in record()["items"]}["schedule s-second"] == [
        "$LWT_DATA_ROOT/data/stage6/s-second/freeze.json: not found"]
