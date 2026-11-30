"""The hand-written reference rule's Python side (lwt.reference_rule), offline with a fake evaluator. The QL itself
is exercised by the CodeQL runs (`python -m lwt.reference_rule fixture` and `evaluate`) and by the codeql-marked test
below, which runs both fixtures."""

from __future__ import annotations

import csv
import json
import re
from pathlib import Path

import pytest

from lwt import components
from lwt import reference_rule as rr
from lwt.config import LwtPaths
from lwt.refine_run import Case

ZIP4J_FILE = "src/main/java/net/lingala/zip4j/unzip/Unzip.java"
HOST = "x-CVE-2018-1002202-gpt-6.1-sol-20261113-042432"
ENGINE_FILE = "src/main/java/net/lingala/zip4j/unzip/UnzipEngine.java"


def test_the_rule_has_a_cve_and_a_strict_variant_and_never_uses_the_builtin_sanitizer():
    cve, strict = rr.library(False), rr.library(True)
    assert components.defines(cve) and components.defines(strict)
    diff = [(a, b) for a, b in zip(cve.splitlines(), strict.splitlines()) if a != b]
    assert diff == [(rr.STRICT_OFF, rr.STRICT_ON)]
    code = rr.rule_code(cve)                                              # comments may name it, code may not
    assert "PathInjectionSanitizer" not in code and "security.PathSanitizer" not in code
    # Every top-level name but the slot and the relational core is private: a host's own classes never clash.
    public = re.findall(r"^(?!private\b)(?:predicate|class|module)\s+(\w+)", code, flags=re.M)
    assert sorted(public) == ["checkReads", "guards", "isContainmentGuarded"]
    assert "positive control for the protection slot, not a ceiling" in cve
    for finding in ("REF-002", "REF-003", "REF-006", "REF-007"):          # known limitations, stated in the header
        assert finding in cve


def test_rule_code_ignores_comments_only():
    assert rr.rule_code("/** a */\npredicate p() { any() }  // b\n\n") == rr.rule_code("predicate p() { any() }")
    assert rr.rule_code("predicate p() { any() }") != rr.rule_code("predicate p() { none() }")


def _host(tmp_path: Path) -> tuple[Path, Path]:
    pack = tmp_path / "host"
    pack.mkdir()
    (pack / "qlpack.yml").write_text("name: work\n")
    (pack / "query.ql").write_text("import java\nimport ContainmentGuard\nselect 1\n")
    (pack / "ContainmentGuard.qll").write_text(
        "import java\nimport semmle.code.java.dataflow.DataFlow\n\npredicate isContainmentGuarded(DataFlow::Node node) "
        "{\n  node.asExpr() instanceof MethodCall\n}\n")
    seed = tmp_path / "seed"
    seed.mkdir()
    (seed / "qlpack.yml").write_text("name: seed\n")
    (seed / "query.ql").write_text("import java\nselect 2\n")
    return pack / "query.ql", seed / "query.ql"


def test_installing_an_arm_changes_only_the_slot_and_original_is_the_untouched_query(tmp_path):
    query, seed = _host(tmp_path)
    own = (query.parent / "ContainmentGuard.qll").read_text()
    out = {arm: rr.install(query, seed, tmp_path / "packs" / "h" / arm, arm) for arm in rr.ARMS}
    for arm in ("none", "builtin", "reference_cve", "reference_strict", "restored"):
        assert out[arm].read_text() == query.read_text()                    # the rest of the query is identical
    slot = {arm: (out[arm].parent / "ContainmentGuard.qll").read_text() for arm in rr.ARMS if arm != "original"}
    assert slot["none"] == components.without_component(own)
    assert slot["builtin"] == components.builtin_only(own)
    assert slot["restored"] == own
    assert slot["reference_cve"] == rr.library(False) and slot["reference_strict"] == rr.library(True)
    assert out["original"].read_text() == seed.read_text()
    assert not (out["original"].parent / "ContainmentGuard.qll").exists()
    assert "@" not in "".join(str(p) for p in out.values())


def _source(root: Path, writes: bool = True) -> Path:
    """A zip4j-shaped case source: the target method with a check (line 4) and a directory write (line 6) unless
    WRITES is false, and UnzipEngine's regular-file write, the designated operation (line 3 of its file)."""
    f = root / ZIP4J_FILE
    f.parent.mkdir(parents=True)
    f.write_text("class Unzip {\n  private void initExtractFile(String outPath) {\n    File file = new File(outPath);\n"
                 "    check(file);\n    // the write\n" + ("    file.mkdirs();\n" if writes else "    file.exists();\n")
                 + "  }\n}\n")
    (root / ENGINE_FILE).write_text("class UnzipEngine {\n  private FileOutputStream getOutputStream(File file) {\n"
                                    "    return new FileOutputStream(file);\n  }\n}\n")
    return root


def _cases(tmp_path: Path) -> list[Case]:
    def case(cid, kind, base=None, family=None, cve=None, strict=None, status="accepted", expected=None):
        row = ({"base": base, "family": family, "label_cve": cve, "label_strict": strict, "label_status": status}
               if family else None)
        return Case(cid, kind, _source(tmp_path / cid), None, (f"{ZIP4J_FILE}::initExtractFile",), (), expected, row)
    return [case("reference-vulnerable", "reference", expected=True),
            case("reference-fixed", "reference", expected=False),
            case("ZS-v0", "final", "vulnerable", "T00", "vulnerable", "vulnerable"),
            case("ZS-f0", "final", "fixed", "T00", "target_negative", "vulnerable"),
            case("ZS-f4", "final", "fixed", "T04", "target_negative", "target_negative"),
            case("ZS-7f", "twin", "fixed", "T07F", "vulnerable", "vulnerable", "pending"),
            case("ZS-8f", "twin", "fixed", "T08F", "vulnerable", "vulnerable", "pending"),
            case("ZS-4b", "twin", "fixed", "T04B", "vulnerable", "vulnerable", "pending")]


def _sarif(path: Path, ends: list[tuple[str, int]]) -> Path:
    """Results ending at ENDS (file, line); each has a code flow passing the target method's line 3."""
    results = [{"locations": [_loc(f, line)], "codeFlows": [{"threadFlows": [{"locations": [
        {"location": _loc(ZIP4J_FILE, 3)}, {"location": _loc(f, line)}]}]}]} for f, line in ends]
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"runs": [{"results": results}]}))
    return path


def _loc(file: str, line: int) -> dict:
    return {"physicalLocation": {"artifactLocation": {"uri": file}, "region": {"startLine": line}}}


def _evaluated(tmp_path: Path, ends: dict) -> tuple[dict, list[Case]]:
    query, seed = _host(tmp_path)
    cases = _cases(tmp_path)

    def row(q, c):
        if ends[c.case_id] == "error":
            return {"positive": None, "positive_with_sink": None, "error_kind": "compile"}
        key = f"{q.parent.name}-{c.case_id}"
        _sarif(tmp_path / "sarif" / key / "results.sarif", ends[c.case_id])
        flagged = any(f == ZIP4J_FILE for f, _ in ends[c.case_id])
        return {"positive": flagged, "positive_with_sink": bool(ends[c.case_id]), "error_kind": None, "result_key": key}

    record = rr.evaluate({HOST: (rr.ZIP4J, query, seed)}, ["reference_cve", "original"], {rr.ZIP4J: cases}, row,
                         lambda key: tmp_path / "sarif" / key / "results.sarif", tmp_path / "packs", workers=2)
    return record, cases


# Where each case's alert ends: the directory write (6), the check (4, a non-write sink), the operation (UnzipEngine's
# regular-file write), none, or an error.
ENDS = {"reference-vulnerable": [(ZIP4J_FILE, 6), (ENGINE_FILE, 3)], "reference-fixed": [(ZIP4J_FILE, 4)],
        "ZS-v0": [(ZIP4J_FILE, 6)], "ZS-f0": [(ENGINE_FILE, 3)], "ZS-f4": [], "ZS-7f": [(ZIP4J_FILE, 6), (ENGINE_FILE, 3)],
        "ZS-8f": [(ZIP4J_FILE, 6), (ENGINE_FILE, 3)], "ZS-4b": "error"}


def test_evaluate_records_method_operation_and_write_verdicts_label_statuses_and_pairs(tmp_path):
    """The method-level verdict is the evaluator's (QLCoder's rule). The operation level counts an alert only if it ends
    on the subject's designated operation (zip4j: UnzipEngine's regular-file write); the target method's writes are a
    separate diagnostic. An error is neither. Each case keeps its label status; each pair its measured edit."""
    record, _ = _evaluated(tmp_path, ENDS)
    res = record["results"][HOST]["reference_cve"]
    assert {k: (v["positive"], v["operation"], v["write"]) for k, v in res.items()} == {
        "reference-vulnerable": (True, True, True), "reference-fixed": (True, False, False),
        "ZS-v0": (True, False, True), "ZS-f0": (False, True, False), "ZS-f4": (False, False, False),
        "ZS-7f": (True, True, True), "ZS-8f": (True, True, True), "ZS-4b": (None, None, None)}
    assert res["reference-fixed"]["sites"] == [f"{ZIP4J_FILE}:4"] and "sites" not in res["ZS-v0"]
    case = record["cases"][rr.ZIP4J]
    assert case["reference-fixed"]["label_cve"] == "target_negative"          # its rebuild's labels (T00 on fixed)
    assert case["reference-fixed"]["label_status"] == "accepted" and case["ZS-7f"]["label_status"] == "pending"
    assert case["ZS-f0"]["write_sites"] == [f"{ZIP4J_FILE}:6"]
    assert case["ZS-f0"]["operation_sites"] == [f"{ENGINE_FILE}:3"]
    assert record["hosts"][HOST]["original"].endswith("seed/query.ql")
    (p7, p8, p4) = record["pairs"][rr.ZIP4J]                                 # T09F absent
    assert (p7["name"], p7["files"], p7["added"], p7["removed"]) == ("other value", 0, 0, 0)
    assert p4["name"] == "helper result ignored" and p4["diff"] == []


def test_scores_count_supported_labels_apart_from_the_pending_twins(tmp_path):
    record, _ = _evaluated(tmp_path, ENDS)
    case = record["cases"][rr.ZIP4J]
    method = {k: v["positive"] for k, v in record["results"][HOST]["reference_cve"].items()}
    s = rr.score(method, case, "label_cve", rr.supported)
    # Supported: the reference pair, T00 on both bases, T04; the twins are pending. Pairs count over all cases.
    assert (s["vulnerable_alerted"], s["vulnerable"], s["safe_alerted"], s["safe"], s["errors"]) == (2, 2, 1, 3, 0)
    assert (s["complete_pairs"], s["pairs"], sorted(s["incomplete"])) == (2, 3, ["helper result ignored"])
    at_op = rr.score({k: v["operation"] for k, v in record["results"][HOST]["reference_cve"].items()}, case, "label_cve")
    assert (at_op["complete_pairs"], at_op["pairs"]) == (0, 3)              # T00 fixed alerts at the operation
    assert rr.score(method, case, "label_strict")["pairs"] == 1              # T00 fixed is not safe under strict


def test_slot_decided_needs_an_alert_and_a_quiet_verdict_among_arms_that_ran(tmp_path):
    record, _ = _evaluated(tmp_path, ENDS)
    res = record["results"][HOST]
    # The two arms agree everywhere except where one errs: nothing is slot-decided.
    res["original"] = {k: dict(v) for k, v in res["reference_cve"].items()}
    res["original"]["ZS-f4"] |= {"positive": None, "operation": None, "write": None, "error_kind": "compile"}
    assert rr.decided(record, "reference_cve", "label_cve", "positive") == (0, 0)
    res["original"]["ZS-v0"]["positive"] = False                             # a real disagreement on a supported case
    assert rr.decided(record, "reference_cve", "label_cve", "positive") == (1, 1)
    assert rr.decided(record, "original", "label_cve", "positive") == (1, 0)
    res["original"]["ZS-8f"]["positive"] = False                             # on a pending twin: counted apart
    assert rr.decided(record, "reference_cve", "label_cve", "positive",
                      lambda c: c["label_status"] == "pending") == (1, 1)


def test_restoration_compares_only_host_cases_where_both_returned_verdicts(tmp_path):
    record, _ = _evaluated(tmp_path, ENDS)
    res = record["results"][HOST]
    res["restored"] = {k: dict(v) for k, v in res["original"].items()}
    res["restored"]["ZS-v0"]["operation"] = True                             # differs at one level
    r = rr.restoration(record)
    assert (r["same"], r["differ"], r["unavailable"]) == (6, 1, 1)           # ZS-4b erred in both
    assert (r["site_same"], r["site_differ"]) == (2, 0)


def test_twin_cases_read_the_protocols_records_and_labels(tmp_path):
    data, repo = tmp_path / "data", tmp_path / "repo"
    (data / "data" / "challenges").mkdir(parents=True)
    (repo / "private_evaluation").mkdir(parents=True)
    rec = {"challenge_id": "ZS-1", "cve": rr.ZIP4J, "source": str(tmp_path / "src"), "target_file": ZIP4J_FILE,
           "target_methods": [f"{ZIP4J_FILE}::initExtractFile"], "sink_methods": []}
    (data / "data" / "challenges" / f"{rr.ZIP4J}.twins.public.jsonl").write_text(json.dumps(rec) + "\n")
    (data / "data" / "challenges" / f"{rr.ZIP4J}.twins.dbs.jsonl").write_text(
        json.dumps({"challenge_id": "ZS-1", "db": None, "error_kind": "build"}) + "\n")
    with (repo / "private_evaluation" / f"{rr.ZIP4J}.twins.labels.csv").open("w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["challenge_id", "cve", "base", "family", "escapes", "label_cve", "label_strict", "label_status"])
        w.writerow(["ZS-1", rr.ZIP4J, "fixed", "T08F", "parent;sibling", "vulnerable", "vulnerable", "pending"])
    (case,) = rr.twin_cases(LwtPaths(repo=repo, data=data), rr.ZIP4J)
    assert (case.case_id, case.kind, case.db, rr.case_key(case)) == ("ZS-1", "twin", None, ("fixed", "T08F"))
    assert rr.label_status(case, [case]) == "pending"


def test_the_twin_labels_are_the_protocols_copies(repo_root):
    """The twins' labels: four vulnerable twins per subject, accepted on both checkers' agreement (D-071)."""
    for cve in (rr.PLEXUS, rr.ZIP4J):
        with (repo_root / "private_evaluation" / f"{cve}.twins.labels.csv").open() as f:
            rows = list(csv.DictReader(f))
        assert sorted(r["family"] for r in rows) == ["T04B", "T07F", "T08F", "T09F"]
        assert {(r["base"], r["label_cve"], r["label_strict"], r["label_status"]) for r in rows} == {
            ("fixed", "vulnerable", "vulnerable", "accepted")}
        assert {r["basis"] for r in rows} == {"agreed"}


def test_edit_size_lists_the_changed_lines_and_is_unavailable_without_sources(tmp_path):
    a, b = _source(tmp_path / "a"), _source(tmp_path / "b", writes=False)
    (b / "Extra.java").write_text("class Extra {}\n")
    size = rr.edit_size(a, b)
    assert (size["files"], size["added"], size["removed"]) == (2, 2, 1)
    assert size["diff"] == ["+class Extra {}", "-file.mkdirs();", "+file.exists();"]   # files in path order
    assert rr.edit_size(a, tmp_path / "gone")["unavailable"] is True


def test_fixture_expectations_name_both_labels():
    source = "a\nwrite(); // expect: alert\nwrite(); // expect: quiet; strict: alert\nother();\n"
    assert rr.expectations(source) == {"2": ("alert", "alert"), "3": ("quiet", "alert")}
    for name in rr.FIXTURE_NAMES:
        (java,) = (rr.FIXTURES / name / "src").glob("*.java")
        verdicts = set(rr.expectations(java.read_text()).values())
        assert ("alert", "alert") in verdicts and ("quiet", "quiet") in verdicts


def test_fixture_slots_are_the_rule_stubbed_or_reduced_to_the_builtin():
    assert rr.fixture_library("none") == components.without_component(rr.library(False))
    assert "node instanceof PathInjectionSanitizer }" in rr.fixture_library("builtin")
    assert rr.fixture_library("reference_strict") == rr.library(True)


def test_endpoints_are_the_location_and_the_last_flow_steps():
    result = {"locations": [_loc(ZIP4J_FILE, 6)], "codeFlows": [{"threadFlows": [{"locations": [
        {"location": _loc(ZIP4J_FILE, 3)}, {"location": _loc(ZIP4J_FILE, 7)}]}]}]}
    assert rr.endpoints(result) == {f"{ZIP4J_FILE}:6", f"{ZIP4J_FILE}:7"}


def test_the_report_computes_its_numbers_from_the_record_and_gates_the_notes_on_its_digest(tmp_path):
    record, _ = _evaluated(tmp_path, ENDS)
    record["arms"] = ["none", "reference_cve", "restored", "original"]
    res = record["results"][HOST]
    res["none"] = {k: dict(v) | {"positive": v["positive"] is not None or None} for k, v in res["reference_cve"].items()}
    res["restored"] = {k: dict(v) for k, v in res["original"].items()}
    record |= {"path": "/r/record.json", "at": "now", "code": {"commit": "abc"}, "rule_sha256": "f" * 64}
    out = tmp_path / "reference_rule"
    (tmp_path / "reference_rule_notes.md").write_text(f"<!-- record sha256: {'a' * 64} -->\nNOTES ABOUT RUN A\n")
    text = rr.report(record, None, out, record_sha256="a" * 64).read_text()
    assert "NOTES ABOUT RUN A" in text and "record sha256" not in text
    assert "1 hosts, 4 arms, 32 host-arm-case rows, 4 errors." in text
    assert "Label statuses: accepted 5, pending 3." in text
    # ZS-f0 and ZS-f4 are quiet under the reference arm and alert under none: slot-decided, and right.
    assert "| reference (cve) | label_cve | 2/2 |" in text
    assert "| none | label_cve | 0/2 |" in text
    assert "## One-edit twin pairs: agreement with the pending twin labels" in text
    assert "Where both returned verdicts, `restored` gives `original`'s verdicts on 7 of 7 host-cases" in text
    assert "## Fixtures" not in text                                      # no fixture record, no fixture conclusions
    other = rr.report(record, None, out, record_sha256="b" * 64).read_text()
    assert "NOTES ABOUT RUN A" not in other and "omitted: they interpret record aaaaaaaaaaaaaaaa" in other
    rows = list(csv.DictReader((tmp_path / "reference_rule.csv").open()))
    assert len(rows) == 32 and {r["label_status"] for r in rows} == {"accepted", "pending"}


def test_the_report_gives_fixture_conclusions_only_with_the_fixture(tmp_path):
    record, _ = _evaluated(tmp_path, ENDS)
    fixture = {"path": "/r/fixture.json", "at": "now", "rule_sha256": "f" * 64, "fixtures": {"REF-X": {
        "db": "d" * 64, "expected": {"6": ["alert", "alert"], "7": ["quiet", "alert"]},
        "expected_methods": {"m": ["alert", "alert"]},
        "arms": {a: {"uses": {"6": "alert", "7": "alert" if a in ("none", "reference_strict") else "quiet"},
                     "methods": {"m": "alert"}} for a in rr.FIXTURE_ARMS}}}}
    text = rr.report(record, fixture, tmp_path / "reference_rule").read_text()
    assert "reference (cve) gives the expected verdict on 2 of 2 uses and reference (strict) on 2 of 2." in text
    assert "| 7 | quiet | alert | alert | quiet | quiet | alert |" in text


@pytest.mark.codeql
def test_the_rule_gives_every_fixture_use_its_expected_verdict(repo_root, data_root, codeql_home, tmp_path):
    """The QL on both fixtures: each reference variant gives every marked use and method the verdict its comment
    names under its own label (per use: REF-001 to REF-003's cases among them); the stubbed slot alerts on every
    two-write use."""
    from lwt.codeql_runner import CodeQLRunner
    runner = CodeQLRunner(LwtPaths(repo=repo_root, data=data_root), codeql_home, threads=4, ram_mb=8192,
                          cache_root=tmp_path / "cache", scratch_root=tmp_path / "scratch")
    record = rr.fixture_check(runner, tmp_path / "packs")
    for name, fx in record.items():
        for arm, i in (("reference_cve", 0), ("reference_strict", 1)):
            agree = rr.fixture_agreement(fx, arm, i)
            assert not agree["wrong_uses"] and not agree["wrong_methods"], (name, arm, agree)
    assert set(record["REF-TWO-WRITES"]["arms"]["none"]["uses"].values()) == {"alert"}


def test_the_evaluated_rule_is_read_from_a_records_frozen_reference_pack(tmp_path):
    query, seed = _host(tmp_path)
    frozen = rr.install(query, seed, tmp_path / "packs" / HOST / "reference_cve", "reference_cve")
    record = {"hosts": {HOST: {"packs": {"reference_cve": str(frozen)}}}}
    assert rr._evaluated_rule(record) == rr.library(False)
    assert rr.rule_code(rr._evaluated_rule(record)) == rr.rule_code(rr.library(False))


def test_the_report_refuses_a_record_without_operation_verdicts(tmp_path):
    """REF-013: a record written before operation scoring is never scored as if every verdict were missing."""
    record, _ = _evaluated(tmp_path, ENDS)
    assert rr.scored(record)
    for rows in record["results"][HOST].values():
        for r in rows.values():
            del r["operation"]
    assert not rr.scored(record)
    with pytest.raises(SystemExit, match="rescore"):
        rr.report(record, None, tmp_path / "reference_rule")
    assert not (tmp_path / "reference_rule.md").exists()


def test_errors_on_supported_labels_are_listed_apart_from_disagreements_with_pending_ones(tmp_path):
    """REF-010: a pending twin's verdict that differs from its provisional label is a disagreement, not an error."""
    record, _ = _evaluated(tmp_path, ENDS)
    record["arms"] = ["reference_cve", "original"]
    record["results"][HOST]["reference_cve"]["ZS-8f"]["positive"] = False        # pending, vulnerable, quiet
    record["results"][HOST]["reference_cve"]["ZS-v0"]["positive"] = False        # accepted, vulnerable, quiet
    lines = rr._wrong_cases(record)
    errors = lines[:lines.index("## Disagreements with provisional labels")]
    pending = lines[lines.index("## Disagreements with provisional labels"):]
    assert any("| ZS-v0 |" in line for line in errors) and not any("| ZS-8f |" in line for line in errors)
    assert any("| ZS-8f |" in line for line in pending) and not any("| ZS-v0 |" in line for line in pending)


def test_agreement_counts_the_arms_that_returned_a_verdict(tmp_path):
    """REF-005: agreement is unavailable when fewer than two arms returned a verdict; otherwise it names how many."""
    record, _ = _evaluated(tmp_path, ENDS)
    assert rr._agreement(record, HOST, "ZS-v0", ["positive"]) == "yes (2 of 2 arms)"
    record["results"][HOST]["original"]["ZS-v0"]["positive"] = False
    assert rr._agreement(record, HOST, "ZS-v0", ["positive"]) == "no (2 of 2 arms)"
    record["arms"] = ["reference_cve"]
    assert rr._agreement(record, HOST, "ZS-v0", ["positive"]) == "unavailable (1 of 1 arms returned a verdict)"
    record["arms"] = ["reference_cve", "original"]
    assert rr._agreement(record, HOST, "ZS-4b", ["positive"]).startswith("unavailable (0 of 2")   # both erred


def test_augment_takes_both_labels_and_their_status_from_the_same_review_row(tmp_path):
    """REF-014: after a review changes a twin's label and status, rescoring never pairs the new status with the old
    value."""
    record, cases = _evaluated(tmp_path, ENDS)
    assert record["cases"][rr.ZIP4J]["ZS-8f"]["label_cve"] == "vulnerable"
    reviewed = [Case(c.case_id, c.kind, c.source, c.db, c.target_methods, c.sink_methods, c.expected,
                     (c.row | {"label_cve": "target_negative", "label_status": "accepted"}) if c.case_id == "ZS-8f"
                     else c.row) for c in cases]
    rr.augment(record, {rr.ZIP4J: reviewed}, lambda key: tmp_path / "sarif" / key / "results.sarif")
    assert (record["cases"][rr.ZIP4J]["ZS-8f"]["label_cve"], record["cases"][rr.ZIP4J]["ZS-8f"]["label_status"]) \
        == ("target_negative", "accepted")


def test_rescore_rebuilds_its_cases_from_the_record_and_label_files_without_databases(tmp_path, monkeypatch):
    """REF-015: rescoring reads sources and labels only; it never reaches the database builder."""
    record, cases = _evaluated(tmp_path, ENDS)
    repo = tmp_path / "repo"
    (repo / "private_evaluation").mkdir(parents=True)
    with (repo / "private_evaluation" / f"{rr.ZIP4J}.labels.csv").open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["challenge_id", "base", "family", "label_cve", "label_strict", "label_status"])
        w.writeheader()
        w.writerows({"challenge_id": c.case_id, **c.row} for c in cases if c.row)
    monkeypatch.setattr("lwt.codeql_runner.CodeQLRunner.create_db",
                        lambda *a, **k: pytest.fail("rescore must not build a database"))
    rebuilt = rr.record_cases(LwtPaths(repo=repo, data=tmp_path / "data"), record)[rr.ZIP4J]
    assert [c.case_id for c in rebuilt] == [c.case_id for c in cases] and all(c.db is None for c in rebuilt)
    assert {c.case_id: rr.label_status(c, rebuilt) for c in rebuilt} == {
        c.case_id: rr.label_status(c, cases) for c in cases}
    again = rr.augment(json.loads(json.dumps(record)), {rr.ZIP4J: rebuilt},
                       lambda key: tmp_path / "sarif" / key / "results.sarif")
    assert again["cases"] == record["cases"] and again["results"] == record["results"]


def test_the_provisional_table_holds_only_returned_verdicts_on_pending_labels(tmp_path):
    """REF-010 (round 4): a failed analysis is no disagreement, and a case of unknown status is in neither table."""
    record, _ = _evaluated(tmp_path, ENDS)
    record["arms"] = ["reference_cve", "original"]
    record["results"][HOST]["reference_cve"]["ZS-8f"]["positive"] = False        # pending, returned, disagrees
    record["cases"][rr.ZIP4J]["ZS-f4"]["label_status"] = "unknown"              # neither supported nor pending
    record["results"][HOST]["reference_cve"]["ZS-f4"]["positive"] = True         # safe, alerted
    lines = rr._wrong_cases(record)
    pending = lines[lines.index("## Disagreements with provisional labels"):]
    assert any("| ZS-8f |" in line for line in pending)
    assert not any(f"| {cid} |" in line for line in lines for cid in ("ZS-4b", "ZS-f4"))   # an error; unknown status


def test_rescore_names_recorded_cases_without_a_review_row(tmp_path):
    """REF-015 (round 4): a missing label file stops the rescore, naming the cases, instead of dropping pairs."""
    record, cases = _evaluated(tmp_path, ENDS)
    repo = tmp_path / "repo"
    (repo / "private_evaluation").mkdir(parents=True)
    with (repo / "private_evaluation" / f"{rr.ZIP4J}.labels.csv").open("w", newline="") as f:   # no twin file
        w = csv.DictWriter(f, fieldnames=["challenge_id", "base", "family", "label_cve", "label_strict", "label_status"])
        w.writeheader()
        w.writerows({"challenge_id": c.case_id, **c.row} for c in cases if c.row and c.kind != "twin")
    with pytest.raises(SystemExit, match="ZS-4b, ZS-7f, ZS-8f"):
        rr.record_cases(LwtPaths(repo=repo, data=tmp_path / "data"), record)


def test_the_pair_wording_follows_the_pair_members_label_statuses(tmp_path):
    """Pair completion is agreement with provisional labels while any pair member's label is unsupported (the twins'
    were pending until D-071), and correctness on supported labels once every member's is; only pair members count."""
    record, _ = _evaluated(tmp_path, ENDS)
    case = record["cases"][rr.ZIP4J]
    assert not rr.pairs_supported(record)                                     # the three twins are pending
    text = rr.report(record, None, tmp_path / "pending").read_text()
    assert "## One-edit twin pairs: agreement with the pending twin labels" in text
    assert "| Pairs, method (pending) | Pairs, operation (pending) |" in text
    case["ZS-7f"]["label_status"] = "accepted"
    assert not rr.pairs_supported(record)                                     # ZS-8f and ZS-4b still pending
    case["ZS-8f"]["label_status"] = case["ZS-4b"]["label_status"] = "accepted"
    case["ZS-v0"]["label_status"] = "pending"                                 # in no pair
    assert rr.pairs_supported(record)
    text = rr.report(record, None, tmp_path / "accepted").read_text()
    assert "\n## One-edit twin pairs\n" in text and "Every pair's members carry supported labels." in text
    assert "pair completion is correctness on supported labels" in text
    assert not any(old in text for old in ("their labels are pending", "Every pair has a pending member",
                                           "Pending twins: complete one-edit pairs"))
    assert "| Pairs, method | Pairs, operation |" in text and "Pairs, method (pending)" not in text
    case["ZS-f0"]["label_status"] = "unknown"                                 # a pair's safe member, not supported
    assert not rr.pairs_supported(record)
