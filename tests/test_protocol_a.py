"""Protocol A matching: an alert counts for the target method it touches, wherever its line is."""

from __future__ import annotations

import json

from lwt.protocol_a import classify, target_spans


def _sarif(tmp_path, results):
    p = tmp_path / "r.sarif"
    p.write_text(json.dumps({"runs": [{"results": results}]}))
    return p


def _loc(uri, line):
    return {"physicalLocation": {"artifactLocation": {"uri": uri}, "region": {"startLine": line}}}


def test_alerts_touching_a_target_method_by_location_or_code_flow(tmp_path):
    (tmp_path / "A.java").write_text("class A {\n  void other() {\n  }\n\n  void target() {\n    x();\n  }\n}\n")
    spans = target_spans(tmp_path, ["A.java::target"])
    assert spans == {"A.java": [(5, 7)]}
    flow = {"codeFlows": [{"threadFlows": [{"locations": [{"location": _loc("A.java", 2)}, {"location": _loc("A.java", 6)}]}]}]}
    sarif = _sarif(tmp_path, [{"locations": [_loc("A.java", 2)], **flow},     # flow reaches the target
                              {"locations": [_loc("A.java", 2)]},              # elsewhere
                              {"locations": [_loc("B.java", 6)]}])             # another file, same line
    assert classify(sarif, spans) == {"positive": True, "positive_with_sink": True, "alerts_in_target": 1,
                                      "alerts_at_sink": 0, "alerts_elsewhere": 2}
    assert classify(_sarif(tmp_path, []), spans)["positive"] is False


def test_the_sink_rule_also_counts_alerts_in_the_write_method(tmp_path):   # review S3-002
    (tmp_path / "A.java").write_text("class A {\n  void sink() {\n  }\n\n  void target() {\n    x();\n  }\n}\n")
    spans, sink = target_spans(tmp_path, ["A.java::target"]), target_spans(tmp_path, ["A.java::sink"])
    row = classify(_sarif(tmp_path, [{"locations": [_loc("A.java", 2)]}]), spans, sink)
    assert row == {"positive": False, "positive_with_sink": True, "alerts_in_target": 0, "alerts_at_sink": 1,
                   "alerts_elsewhere": 0}


def test_a_source_that_differs_from_its_database_is_an_error_not_a_prediction(tmp_path):   # review S3-004
    from types import SimpleNamespace
    from lwt.protocol_a import predict
    (tmp_path / "A.java").write_text("class A {}\n")
    db = SimpleNamespace(spec=SimpleNamespace(source_digest="digest-of-another-tree"))
    row = predict(None, tmp_path / "q.ql", {"challenge_id": "ZS-x", "source": str(tmp_path), "target_methods": []}, db)
    assert row["error_kind"] == "extraction" and row["positive"] is None


def test_fix_methods_are_upstreams_and_count_only_where_declared(tmp_path):   # condition S's matching (S2-006)
    from lwt.protocol_a import fix_methods, present_methods
    zt = "src/main/java/org/zeroturnaround/zip/ZipUtil.java"
    assert fix_methods("CVE-2018-1002201") == [f"{zt}::Unpacker.process", f"{zt}::Unwraper.getRootName",
                                               f"{zt}::Unwraper.process"]
    assert fix_methods("CVE-2023-37460") == [         # its test sources are dropped
        "src/main/java/org/codehaus/plexus/archiver/AbstractUnArchiver.java::AbstractUnArchiver.extractFile"]
    (tmp_path / "A.java").write_text("class A {\n  void kept() {\n  }\n}\n")
    assert present_methods(tmp_path, ["A.java::A.kept", "A.java::A.added", "B.java::B.gone"]) == ["A.java::A.kept"]
