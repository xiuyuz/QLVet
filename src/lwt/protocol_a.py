"""Protocol A: frozen-query generalization on challenges (Stage 3; handoff §14).

A query that QLCoder accepted on a subject's reference pair is frozen and run,
unchanged, on every challenge database of that subject. An alert *touches* a
method when its primary location, or any step of one of its code flows, lies
inside the method (file plus the line span of its declaration and body).
Two rules are recorded for every row, references included:

- ``positive``: an alert touches a target method (the patched method, and any
  method the rewrite adds). This is QLCoder's method-level rule, the one the
  reference pair was accepted under.
- ``positive_with_sink``: an alert touches a target method or the method
  where the write happens, when that lies outside the patched method (zip4j;
  review S3-002).

Other alerts are counted, not adjudicated. Line offsets between variants never
matter: spans are recomputed in each variant's own source.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from pathlib import Path

from lwt.challenges import method_spans
from lwt.codeql_runner import CodeQLError, CodeQLRunner, DbRecord, DbSpec
from lwt.config import benchmark_rows
from lwt.provenance import tree_digest


def load_db(db_dir: Path) -> DbRecord:
    """A cached database from its directory (<key>/db) and metadata."""
    meta = json.loads((db_dir.parent / "LWT_DB.json").read_text())
    return DbRecord(meta["key"], db_dir.parent, DbSpec(**meta["spec"]), True, meta)


def fix_methods(cve: str) -> list[str]:
    """"file::Class.method" for each fix method, as upstream keys them (file, class, method; review S2-006):
    upstream's data/fix_info.csv (or, for an extra target outside upstream's benchmark, its row there; D-075), main
    sources only."""
    return sorted({f"{r['file']}::{r['class'].split('$')[-1].split('.')[-1]}.{r['method']}"
                   for r in benchmark_rows("fix_info.csv")[1]
                   if r["cve_id"] == cve and r["method"] and r["class"] and "/test/" not in r["file"]})


def present_methods(source_root: Path, targets: Iterable[str]) -> list[str]:
    """The TARGETS declared in SOURCE_ROOT: a method the fix added or removed exists in one version only."""
    present = []
    for t in targets:
        try:
            target_spans(source_root, [t])
        except (ValueError, FileNotFoundError):
            continue
        present.append(t)
    return present


def target_spans(source_root: Path, target_methods: list[str]) -> dict[str, list[tuple[int, int]]]:
    """{relative file: [(first line, last line), ...]} for "file::method" or "file::Class.method" targets
    (every overload of the method; with a class, only inside that class)."""
    spans: dict[str, list[tuple[int, int]]] = {}
    for target in target_methods:
        file, method = target.split("::")
        cls, _, name = method.rpartition(".")
        spans.setdefault(file, []).extend(method_spans((source_root / file).read_text(), name, cls or None))
    return spans


def _locations(result: dict) -> list[tuple[str, int]]:
    locs = list(result.get("locations") or [])
    for flow in result.get("codeFlows") or []:
        for thread in flow.get("threadFlows") or []:
            locs += [step.get("location") or {} for step in thread.get("locations") or []]
    out = []
    for loc in locs:
        pl = loc.get("physicalLocation") or {}
        uri, line = (pl.get("artifactLocation") or {}).get("uri"), (pl.get("region") or {}).get("startLine")
        if uri and line:
            out.append((uri, int(line)))
    return out


def _touches(result: dict, spans: dict[str, list[tuple[int, int]]]) -> bool:
    return any(lo <= line <= hi for uri, line in _locations(result) for lo, hi in spans.get(uri, []))


def classify(sarif: Path, spans: dict[str, list[tuple[int, int]]],
             sink_spans: dict[str, list[tuple[int, int]]] | None = None) -> dict:
    """Alerts touching a target method, alerts touching only the sink method, and alerts elsewhere."""
    in_target = at_sink = elsewhere = 0
    for run in json.loads(sarif.read_text())["runs"]:
        for result in run["results"]:
            if _touches(result, spans):
                in_target += 1
            elif _touches(result, sink_spans or {}):
                at_sink += 1
            else:
                elsewhere += 1
    return {"positive": in_target > 0, "positive_with_sink": in_target + at_sink > 0,
            "alerts_in_target": in_target, "alerts_at_sink": at_sink, "alerts_elsewhere": elsewhere}


def predict(runner: CodeQLRunner, query: Path, challenge: dict, db: DbRecord) -> dict:
    """One frozen query on one challenge. Errors are errors, never negatives (handoff §14).
    The source must be the one the database was built from: spans come from the source, alerts from the
    database (review S3-004)."""
    row = {"challenge_id": challenge["challenge_id"], "query": str(query)}
    if tree_digest(Path(challenge["source"]), symlinks="record") != db.spec.source_digest:
        return {**row, "error_kind": "extraction", "positive": None, "positive_with_sink": None,
                "note": "source differs from its database"}
    try:
        res = runner.analyze(db, query)
    except CodeQLError as e:
        return {**row, "error_kind": e.kind.value, "positive": None, "positive_with_sink": None}
    src = Path(challenge["source"])
    spans = target_spans(src, challenge["target_methods"])
    sink_spans = target_spans(src, challenge.get("sink_methods") or [])
    return {**row, "error_kind": None, "result_key": res.key, **classify(res.sarif_path, spans, sink_spans)}
