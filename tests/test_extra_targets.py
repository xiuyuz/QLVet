"""Extra course targets outside upstream's benchmark (D-075): their project and fix rows, in upstream's columns."""

from __future__ import annotations

import csv
import json
import sys

import pytest

from lwt import config
from lwt.config import REPO_ROOT, benchmark_rows

sys.path.insert(0, str(REPO_ROOT / "scripts"))

REPLICATION_TARGETS = ("CVE-2020-8570", "CVE-2023-45277", "CVE-2023-45278", "CVE-2025-46096")   # D-075, round 1
FRESH_TARGETS = ("CVE-2022-4583", "CVE-2022-21675", "CVE-2022-39367")    # D-085's fresh queue, in its order
RESERVE_TARGETS = ("CVE-2025-14311", "CVE-2026-23907")    # its first two reserves, prepared (amendment of 25 Nov 00:53)
VERIFIED = {**dict.fromkeys(FRESH_TARGETS, "Verified 2026-11-24"),
            **dict.fromkeys(RESERVE_TARGETS, "Verified 2026-11-25")}


def extra_targets() -> frozenset[str]:
    """D-075's targets in s6-extra's configs/split.yaml: the four replication CVEs, then the new CVEs of
    configs/extra_targets/."""
    with (config.EXTRA_DATA / "project_info.csv").open(newline="") as f:
        return frozenset(REPLICATION_TARGETS) | {r["cve_id"] for r in csv.DictReader(f)}


def main_study(subjects: dict) -> dict:
    """SUBJECTS without D-075's extra targets: the main study's split, whose facts (its role counts, the replication's
    counts, a library freeze's leak check) the older tests pin. No library is frozen from s6-extra: the freeze's leak
    check would find "java", the bare name of kubernetes-client/java, in every card."""
    return {c: m for c, m in subjects.items() if c not in extra_targets()}


def _write(path, header, rows):
    with path.open("w", newline="") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(header)
        w.writerows(rows)


def test_the_extra_rows_follow_upstreams_and_never_restate_an_upstream_cve():
    for name in ("project_info.csv", "fix_info.csv"):
        header, rows = benchmark_rows(name)
        with (config.UPSTREAM_DATA / name).open(newline="") as f:
            upstream = list(csv.DictReader(f))
        assert rows[:len(upstream)] == upstream                      # upstream's rows first, unchanged
        extra = config.EXTRA_DATA / name
        if extra.exists():
            with extra.open(newline="") as f:
                assert next(csv.reader(f)) == header
            assert {r["cve_id"] for r in rows[len(upstream):]}.isdisjoint({r["cve_id"] for r in upstream})


def test_a_wrong_header_or_an_upstream_cve_in_the_extra_rows_is_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "EXTRA_DATA", tmp_path)
    header, rows = benchmark_rows("fix_info.csv")
    _write(tmp_path / "fix_info.csv", header[:-1], [["x"] * (len(header) - 1)])
    with pytest.raises(ValueError, match="header"):
        benchmark_rows("fix_info.csv")
    _write(tmp_path / "fix_info.csv", header, [[rows[0][h] for h in header]])
    with pytest.raises(ValueError, match="upstream's"):
        benchmark_rows("fix_info.csv")


def test_an_extra_cve_gets_its_fix_methods_its_builder_rows_and_its_project_row(tmp_path, monkeypatch):
    import prepare_subject
    import stage6_label_builder as lb
    from lwt.protocol_a import fix_methods
    monkeypatch.setattr(config, "EXTRA_DATA", tmp_path)
    monkeypatch.setattr(lb, "EXTRA_FIX_INFO", tmp_path / "fix_info.csv")
    fh, _ = benchmark_rows("fix_info.csv")
    ph, _ = benchmark_rows("project_info.csv")
    fix = {**{h: "" for h in fh}, "project_slug": "o__r_CVE-2099-0001_1", "cve_id": "CVE-2099-0001", "file": "src/main/java/A.java",
           "class": "A", "method": "unzip"}
    test = {**fix, "file": "src/test/java/ATest.java", "class": "ATest", "method": "t"}
    _write(tmp_path / "fix_info.csv", fh, [[r[h] for h in fh] for r in (fix, test)])
    _write(tmp_path / "project_info.csv", ph, [[{"cve_id": "CVE-2099-0001", "github_username": "o"}.get(h, "")
                                                for h in ph]])
    assert fix_methods("CVE-2099-0001") == ["src/main/java/A.java::A.unzip"]          # test sources dropped, as upstream's
    assert lb.fix_info_rows("CVE-2099-0001").splitlines()[1:] == [
        ",".join(r[h] for h in fh) for r in (fix, test)]
    assert prepare_subject.project_row("CVE-2099-0001")["github_username"] == "o"
    with pytest.raises(ValueError, match="no fix_info row"):
        lb.fix_info_rows("CVE-2099-0002")


def test_the_extra_targets_are_held_out_in_groups_of_their_own():
    from lwt import memory, memory_run
    subjects = memory_run.load_split()
    extra = extra_targets()
    assert extra <= set(subjects) and all(subjects[c]["role"] == "course_holdout" for c in extra)
    construction = memory_run.construction(subjects)
    assert not [(c, s) for c in extra for s in construction if memory.shared(subjects[c], subjects[s], memory.GROUPS)]
    assert all(subjects[c]["evidence"][g].startswith(VERIFIED.get(c, "Verified 2026-11-23")) for c in extra
               for g in ("origin_group", "related_group"))


def test_the_fresh_targets_share_no_group_with_a_library_source_or_the_paper_holdout():
    """D-085's fresh queue and its prepared reserves: held out, outside every construction subject's and paper
    holdout's groups. jLEMS and QTIWorks share their origin, Jonathan Leitschuh's 2022 Zip Slip fixes, with Widoco, a
    course holdout only; the reserves share no group at all."""
    from lwt import memory, memory_run
    subjects = memory_run.load_split()
    others = [s for s, m in subjects.items() if m["role"] in (*memory.CONSTRUCTION_ROLES, "paper_holdout")]
    fresh = (*FRESH_TARGETS, *RESERVE_TARGETS)
    assert set(fresh) <= extra_targets()
    assert not [(c, s) for c in fresh for s in others if memory.shared(subjects[c], subjects[s], memory.GROUPS)]
    assert {s for c in fresh for s in subjects
            if s != c and memory.shared(subjects[c], subjects[s], memory.GROUPS)} == {
        "CVE-2022-4772", "CVE-2022-4583", "CVE-2022-39367"}
    from lwt.fresh_criterion import RESERVES
    assert RESERVES[:2] == RESERVE_TARGETS


def _corpus(tmp_path, ids):
    """A corpus with a nist_cve_cache of IDS, each with a 384-dimensional embedding, as the frozen corpus's."""
    from lwt.mcp import chroma_client
    col = chroma_client(tmp_path / "corpus" / "chroma").create_collection("nist_cve_cache")
    col.add(ids=list(ids), documents=[f"record of {i}" for i in ids], metadatas=[{"cve_id": i} for i in ids],
            embeddings=[[0.01 * (k + 1)] * 384 for k in range(len(ids))])
    return tmp_path / "corpus"


def test_a_prepared_run_copy_gives_upstreams_evaluator_the_reviewed_fix_rows_and_the_pinned_nvd_record(tmp_path):
    """Review EX-001 and EX-002: each extra target's run copy of upstream (made by prepare_run, as for synthesis,
    the simple-memory control and matched compute) holds its reviewed fix rows, so upstream's own QueryEvaluator
    finds exactly the fix methods lwt.protocol_a.fix_methods names; its corpus copy holds its pinned NVD record, found
    by the Phase 1 lookup. An upstream CVE's copies are upstream's, byte for byte."""
    import subprocess
    from lwt.config import LwtPaths
    from lwt.mcp import chroma_client
    from lwt.protocol_a import fix_methods
    from lwt.qlcoder_adapter import EXTRA_NVD, prepare_run
    with (config.EXTRA_DATA / "fix_info.csv").open(newline="") as f:
        extra = sorted({r["cve_id"] for r in csv.DictReader(f)})
    upstream_cve = REPLICATION_TARGETS[0]
    corpus = _corpus(tmp_path, [upstream_cve, "CVE-2018-1002200"])        # as the frozen corpus: no extra CVE
    paths = LwtPaths(repo=REPO_ROOT, data=tmp_path / "data")
    (tmp_path / "db").mkdir()
    runs = {}
    for cve in [upstream_cve, *extra]:
        ctx = prepare_run(paths, run_id=f"r-{cve}", cve=cve, harness="claude-code", model="m", condition="Q", stage="s",
                          corpus=corpus, vuln_db=tmp_path / "db", fixed_db=tmp_path / "db")
        runs[cve] = ctx
        lookup = chroma_client(ctx.corpus).get_collection("nist_cve_cache").get(where={"cve_id": cve})["ids"]
        if (EXTRA_NVD / f"{cve}.json").exists() or cve == upstream_cve:   # its own record: the corpus's or the pin
            assert lookup == [cve]
        else:                                                              # an excluded target, never run
            assert lookup == [] and ctx.extra_target["nvd"] is None
        if (EXTRA_NVD / f"{cve}.json").exists():
            assert ctx.extra_target["nvd"]["sha256"]
            doc = chroma_client(ctx.corpus).get_collection("nist_cve_cache").get(ids=[cve])["documents"]
            assert doc == [json.loads((EXTRA_NVD / f"{cve}.json").read_text())["document"]]
    up = runs[upstream_cve]
    assert up.extra_target is None
    for name in ("fix_info.csv", "project_info.csv"):
        assert (up.run_dir / "qlcoder" / "data" / name).read_bytes() == (config.UPSTREAM_DATA / name).read_bytes()
    script = """
import json, sys, types
cases = json.loads(sys.argv[1])
out = {}
for cve, qlcoder in cases:
    sys.modules["config"] = types.SimpleNamespace(FIX_INFO=qlcoder + "/data/fix_info.csv", QUERIES_PATH=qlcoder + "/src/queries")
    sys.path.insert(0, qlcoder + "/src")
    sys.modules.pop("evaluation", None)
    from evaluation import QueryEvaluator
    out[cve] = sorted(QueryEvaluator(".", cve, "fix.diff", "out.json").fixed_locations["methods"])
    sys.path.remove(qlcoder + "/src")
print(json.dumps(out))
"""
    # upstream's config.py defines FIX_INFO as its data/fix_info.csv, which the stub mirrors (its module imports chromadb)
    assert 'FIX_INFO=f"{QL_CODER_ROOT_DIR}/data/fix_info.csv"' in (REPO_ROOT / "upstream/qlcoder/src/config.py").read_text()
    cases = [(cve, str(ctx.run_dir / "qlcoder")) for cve, ctx in runs.items()]
    done = subprocess.run([sys.executable, "-c", script, json.dumps(cases)], capture_output=True, text=True,
                          timeout=300, cwd=tmp_path, env={"PATH": "/usr/bin:/bin", "PYTHONDONTWRITEBYTECODE": "1",
                                                          "HOME": str(tmp_path)})
    assert done.returncode == 0, done.stderr[-2000:]
    seen = json.loads(done.stdout.strip().splitlines()[-1])
    for cve in [upstream_cve, *extra]:
        ours = sorted(fix_methods(cve))
        theirs = sorted("{}::{}.{}".format(*key.split(":")) for key in seen[cve])     # upstream's "file:class:method"
        assert theirs == ours and ours, (cve, theirs, ours)


def test_every_extra_target_is_recorded_and_only_write_targets_run_with_their_pinned_records():
    """Review EX-003 to EX-005: targets.yaml records each extra target before any run of a new CVE; an eligible new
    target protects a file write and has its pinned NVD record; one that does not run says why."""
    import yaml
    from lwt.qlcoder_adapter import EXTRA_NVD
    targets = yaml.safe_load((config.EXTRA_DATA / "targets.yaml").read_text())["targets"]
    assert set(targets) == extra_targets()
    new = extra_targets() - set(REPLICATION_TARGETS)
    for cve, t in targets.items():
        assert t["status"] in ("running", "stopped", "eligible", "excluded", "ineligible"), cve
        if t["status"] == "eligible" or (t["status"] == "running" and cve in new):
            assert t["operation"] == "write" and cve in new and (EXTRA_NVD / f"{cve}.json").exists(), cve
        if t["status"] in ("excluded", "ineligible") or t["operation"] != "write":
            assert t.get("reason"), cve
    assert set(targets["CVE-2020-8570"]["unavailable_families"]) == {"T01", "T08F"} and targets["CVE-2020-8570"]["cohort"]
    assert targets["CVE-2024-22779"]["status"] == "ineligible"                              # EX-010
