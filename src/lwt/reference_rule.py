"""The hand-written reference protection rule (D-064): a positive control for the protection slot, not a ceiling.

The rule is `reference_rule.qll`, installed as a query's `ContainmentGuard.qll`. Two variants: `reference_cve`
(a canonical or normalized prefix check of the same path, effective and before the use; label_cve, the CVE's own
attack) and `reference_strict` (the prefix must also end with a separator, or be a `Path.startsWith`; label_strict).

`evaluate` swaps the slot of frozen host queries, the Stage 5 pilot's four zip4j queries and Stage 5 construction's
integrated queries on the two development subjects, and runs every arm on the subject's cases (`load_cases`,
`case_row`, as `memory_run.replay_attribution` does) and on its one-edit twins (`twin_cases`; S6-004): `none`,
`builtin` (CodeQL's PathInjectionSanitizer only), `reference_cve`, `reference_strict`, `restored` (the host with its
own component) and `original` (the untouched query: the pilot's frozen query; for a construction host, the seed
query it was extracted from). Installing changes only the slot file. Each row has QLCoder's method-level verdict (an
alert's location or flow step in a target method) and the verdict at the subject's designated operation (an alert's
endpoint, its location or the last step of a code flow, on the operation's line; `OPERATIONS`, S6-002), with the
target method's writes as a separately named diagnostic (`WRITES`). `rescore` adds the operation verdicts, label
statuses and pair edit summaries to an earlier record from its saved SARIF, without running CodeQL. `fixture` runs
minimal hosts on two fixture programs (fixtures/java/REF-*) whose uses carry their expected verdicts. `report` writes
reports/memory/reference_rule.md and .csv from the records. Only CodeQL runs; no model is called. Labels are
development data: numbers, not accuracy claims; correctness is claimed only on supported labels (rule 8).

    python -m lwt.reference_rule evaluate [--host NAME]... [--arm ARM]... [--workers N]
    python -m lwt.reference_rule rescore --record RECORD
    python -m lwt.reference_rule fixture
    python -m lwt.reference_rule report --record RECORD [--fixture FIXTURE]
"""

from __future__ import annotations

import argparse
import csv
import difflib
import json
import re
import sys
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from functools import partial
from pathlib import Path

from lwt.components import arm_pack, builtin_only, without_component
from lwt.config import REPO_ROOT, LwtPaths
from lwt.protocol_a import target_spans
from lwt.provenance import code_state, file_sha256
from lwt.qlfiles import freeze_query
from lwt.refine_run import Case, assemble

RULE = Path(__file__).with_name("reference_rule.qll")
STRICT_OFF, STRICT_ON = "private predicate refStrict() { none() }", "private predicate refStrict() { any() }"
FIXTURES = REPO_ROOT / "fixtures" / "java"
FIXTURE_NAMES = ("REF-TWO-WRITES", "REF-SAME-VALUE")
REPORT = REPO_ROOT / "reports" / "memory" / "reference_rule"

ZIP4J, PLEXUS = "CVE-2018-1002202", "CVE-2018-1002200"
# Host queries: the pilot's four zip4j units that used a component (attribution replay), and Stage 5 construction's
# integrated queries on the two development subjects (raw and VS extraction, both blocks).
PILOT = tuple(f"t-{ZIP4J}-claude-sonnet-5-5-20261113-{t}" for t in ("104839", "093637", "105742", "100938"))
CONSTRUCTION = tuple(f"x-{cve}-{model}-20261113-{t}" for cve, model, t in (
    (PLEXUS, "claude-sonnet-5-5", "031655"), (PLEXUS, "claude-sonnet-5-5", "041818"),
    (PLEXUS, "gpt-6.1-sol", "035100"), (PLEXUS, "gpt-6.1-sol", "051003"),
    (ZIP4J, "claude-sonnet-5-5", "031655"), (ZIP4J, "claude-sonnet-5-5", "040515"),
    (ZIP4J, "gpt-6.1-sol", "042432"), (ZIP4J, "gpt-6.1-sol", "053244")))
ARMS = ("none", "builtin", "reference_cve", "reference_strict", "restored", "original")
LABELS = ("label_cve", "label_strict")
# Verdict levels, by their record key: QLCoder's method-level rule, the designated operation, and (a diagnostic) the
# target method's writes.
LEVELS = {"method": "positive", "operation": "operation"}
DIAGNOSTIC = {"target-method writes": "write"}
SUPPORTED = ("accepted", "oracle")      # label statuses correctness claims may rest on (rule 8); "pending" may not

# Each subject's designated operation (Stage 6 protocol §5, S6-002; branch s6-scoring, SubjectSpec.operation):
# "file::method" and an anchor that occurs once in it. The oracle's probes write in `write`.
OPERATIONS = {ZIP4J: ("src/main/java/net/lingala/zip4j/unzip/UnzipEngine.java::getOutputStream",
                      "new FileOutputStream(file)"),
              PLEXUS: ("src/main/java/org/codehaus/plexus/archiver/AbstractUnArchiver.java::extractFile",
                       "new FileOutputStream("),
              "probe": ("Extractor.java::write", "new FileOutputStream(")}
# The target method's writes (the diagnostic): zip4j's directory branch, plexus-archiver's four writes, the probes'.
WRITES = {ZIP4J: ("src/main/java/net/lingala/zip4j/unzip/Unzip.java::initExtractFile", r"\.mkdirs\(\)"),
          PLEXUS: ("src/main/java/org/codehaus/plexus/archiver/AbstractUnArchiver.java::extractFile",
                   r"\.mkdirs\(\)|new FileOutputStream\(|createSymbolicLink\("),
          "probe": ("Extractor.java::write", r"\.mkdirs\(\)|new FileOutputStream\(")}

# The one-edit twin pairs of the Stage 6 protocol (S6-004; branch s6-scoring, lwt.stage6_scoring.PAIRS): on the fixed
# base, the rebuilt fixed version T00 with T07F, T08F and T09F, and the helper T04 with T04B. Members are (base, family).
PAIRS = (("other value", "the fixed version's check on another value", ("fixed", "T00"), ("fixed", "T07F")),
         ("result ignored", "the fixed version's check, its result ignored", ("fixed", "T00"), ("fixed", "T08F")),
         ("check after use", "the fixed version's check after the write", ("fixed", "T00"), ("fixed", "T09F")),
         ("helper result ignored", "T04's helper call, its result ignored", ("fixed", "T04"), ("fixed", "T04B")))


def library(strict: bool) -> str:
    """The rule's text, cve or strict variant."""
    text = RULE.read_text()
    if STRICT_OFF not in text:
        raise ValueError(f"{RULE} has no strict switch")
    return text.replace(STRICT_OFF, STRICT_ON) if strict else text


def rule_code(text: str) -> str:
    """QL TEXT without comments and blank lines: what changes a library's predictions."""
    text = re.sub(r"/\*.*?\*/|//[^\n]*", "", text, flags=re.S)
    return "\n".join(line.rstrip() for line in text.splitlines() if line.strip())


def hosts(paths: LwtPaths) -> dict[str, tuple[str, Path, Path]]:
    """Host name -> (CVE, frozen query with its slot, the untouched original query)."""
    out = {}
    for run in PILOT:
        q = paths.data / "data" / "frozen" / run / "query.ql"
        out[run] = (ZIP4J, q, q)
    for run in CONSTRUCTION:
        out[run] = (run.split("-", 1)[1][:16], paths.runs / run / "out" / "integrated" / "query.ql",
                    paths.runs / run / "out" / "seed-source" / "query.ql")
    return out


def twin_cases(paths: LwtPaths, cve: str) -> list[Case]:
    """CVE's one-edit twins (S6-004): records data/challenges/<CVE>.twins.{public,dbs}.jsonl, labels
    private_evaluation/<CVE>.twins.labels.csv (branch s6-scoring's, with the statuses D-071 gave them), read-only."""
    from lwt.protocol_a import load_db
    root = paths.data / "data" / "challenges"
    public = [json.loads(line) for line in (root / f"{cve}.twins.public.jsonl").read_text().splitlines()]
    dbs = {r["challenge_id"]: r for r in map(json.loads, (root / f"{cve}.twins.dbs.jsonl").read_text().splitlines())}
    with (paths.private_evaluation / f"{cve}.twins.labels.csv").open() as f:
        labels = {r["challenge_id"]: r for r in csv.DictReader(f)}
    return [Case(r["challenge_id"], "twin", Path(r["source"]),
                 load_db(Path(dbs[r["challenge_id"]]["db"])) if dbs.get(r["challenge_id"], {}).get("db") else None,
                 tuple(r["target_methods"]), tuple(r.get("sink_methods") or ()), None, labels[r["challenge_id"]])
            for r in public]


def install(query: Path, original: Path, out: Path, arm: str) -> Path | None:
    """The query for ARM frozen under OUT; None if the host's pack does not define the slot. `none`, `builtin` and
    `restored` rewrite the host's component (`components.arm_pack`), the reference arms replace it with the rule
    (`refine_run.assemble`), and `original` freezes the untouched ORIGINAL."""
    if arm == "original":
        return freeze_query(original, out)
    if arm in ("none", "builtin", "restored"):
        return arm_pack(query, out, {"restored": "both"}.get(arm, arm))
    lib = out.with_name(f"{out.name}.qll")
    lib.parent.mkdir(parents=True, exist_ok=True)
    lib.write_text(library(arm == "reference_strict"))
    return assemble(query, lib, out)


def case_key(case: Case) -> tuple[str, str]:
    if case.row:
        return case.row["base"], case.row["family"]
    return case.kind, case.case_id.split("-", 1)[1]


def label_status(case: Case, cases: Sequence[Case]) -> str:
    """CASE's label status: its row's, its unchanged rebuild's (T00 on its base) for a reference version, "oracle"
    for a probe (labelled by running it, D-034)."""
    if case.row:
        return case.row.get("label_status") or "unknown"
    if case.kind == "reference":
        base = case.case_id.removeprefix("reference-")
        rows = [c.row for c in cases if c.row and c.row.get("family") == "T00" and c.row.get("base") == base]
        return rows[0].get("label_status") or "unknown" if rows else "unknown"
    return "oracle" if case.kind == "probe" else "unknown"


def _sites(source: Path, target: str, pattern: str) -> list[str]:
    file = target.split("::")[0]
    lines = (source / file).read_text(errors="replace").splitlines()
    return [f"{file}:{i}" for lo, hi in target_spans(source, [target]).get(file, [])
            for i in range(lo, hi + 1) if re.search(pattern, lines[i - 1])]


def write_sites(case: Case, cve: str) -> list[str]:
    """"file:line" of each target-method write (`WRITES`) in CASE's own source: the diagnostic."""
    return _sites(case.source, *WRITES["probe" if case.kind == "probe" else cve])


def operation_sites(case: Case, cve: str) -> list[str]:
    """"file:line" of the designated operation (`OPERATIONS`) in CASE's own source; it must occur once."""
    target, anchor = OPERATIONS["probe" if case.kind == "probe" else cve]
    sites = _sites(case.source, target, re.escape(anchor))
    if len(sites) != 1:
        raise ValueError(f"{case.case_id}: operation anchor {anchor!r} found {len(sites)} times")
    return sites


def _location(loc: Mapping) -> str | None:
    pl = loc.get("physicalLocation") or {}
    uri, line = (pl.get("artifactLocation") or {}).get("uri"), (pl.get("region") or {}).get("startLine")
    return f"{uri}:{line}" if uri and line else None


def endpoints(result: Mapping) -> set[str]:
    """Where an alert ends: its location and the last step of each code flow."""
    ends = {_location(loc) for loc in result.get("locations") or []}
    for flow in result.get("codeFlows") or []:
        for thread in flow.get("threadFlows") or []:
            steps = thread.get("locations") or []
            if steps:
                ends.add(_location(steps[-1].get("location") or {}))
    return ends - {None}


def _all_locations(result: Mapping) -> list[str]:
    locs = [_location(loc) for loc in result.get("locations") or []]
    for flow in result.get("codeFlows") or []:
        for thread in flow.get("threadFlows") or []:
            locs += [_location(s.get("location") or {}) for s in thread.get("locations") or []]
    return [s for s in locs if s]


def sarif_results(sarif: Path) -> list[dict]:
    return [r for run in json.loads(sarif.read_text())["runs"] for r in run["results"]]


def evaluate(host_queries: Mapping[str, tuple[str, Path, Path]], arms: Sequence[str],
             cases: Mapping[str, Sequence[Case]], predict_row: Callable[[Path, Case], dict],
             sarif: Callable[[str], Path], out: Path, workers: int = 8) -> dict:
    """Every host in every arm on its CVE's CASES; packs under OUT (no '@' in folder names, D-063). The record has,
    per host, arm and case, the method-level verdict (`positive`; with the sink method, `positive_with_sink`), the
    error kind and the result key, and on the reference pair the alert locations (`sites`); then `augment` adds the
    verdicts at the operation and at the target method's writes, label statuses and pairs. SARIF maps a result key
    to its SARIF file."""
    from lwt.memory_run import case_labels
    packs, jobs = {}, []
    for host, (cve, query, original) in host_queries.items():
        for arm in arms:
            packs[host, arm] = install(query, original, out / host / arm, arm)
            if packs[host, arm] is not None:
                jobs += [(host, arm, c) for c in cases[cve]]
    with ThreadPoolExecutor(workers) as pool:
        rows = list(pool.map(lambda j: predict_row(packs[j[0], j[1]], j[2]), jobs))
    results: dict = {}
    for (host, arm, case), row in zip(jobs, rows):
        r = {k: row.get(k) for k in ("positive", "positive_with_sink", "error_kind", "result_key")}
        if r["positive"] is not None and case.kind == "reference":
            r["sites"] = sorted({s for a in sarif_results(sarif(row["result_key"]))
                                 for s in map(_location, a.get("locations") or []) if s})
        results.setdefault(host, {}).setdefault(arm, {})[case.case_id] = r
    record = {"hosts": {h: {"cve": cve, "query": str(q), "original": str(o),
                            "packs": {a: str(packs[h, a]) if packs[h, a] else None for a in arms}}
                        for h, (cve, q, o) in host_queries.items()},
              "arms": list(arms), "results": results,
              "cases": {cve: {c.case_id: {"key": list(case_key(c)), "kind": c.kind, "source": str(c.source),
                                          **dict(zip(LABELS, case_labels(c, cs)))} for c in cs}
                        for cve, cs in cases.items()}}
    return augment(record, cases, sarif)


def augment(record: dict, cases: Mapping[str, Sequence[Case]], sarif: Callable[[str], Path]) -> dict:
    """RECORD with, for its CASES: each case's labels and label status, both read from the same review row (REF-014),
    and its operation and write sites; each row's verdict at the operation (`operation`) and at the target method's
    writes (`write`), from its saved SARIF (an error stays None); and each subject's pairs with the edit they make,
    measured now on the two programs' Java files (S6-004, REF-012). Rows keep every other field."""
    from lwt.memory_run import case_labels
    for cve, cs in cases.items():
        for c in cs:
            rec = record["cases"][cve].get(c.case_id)
            if rec is not None:
                rec |= {**dict(zip(LABELS, case_labels(c, cs))), "label_status": label_status(c, cs),
                        "operation_sites": operation_sites(c, cve), "write_sites": write_sites(c, cve)}
        by_key = {case_key(c): c for c in cs}
        record.setdefault("pairs", {})[cve] = [
            {"name": name, "edit": edit, "safe": list(s), "vulnerable": list(u),
             **edit_size(by_key[s].source, by_key[u].source)}
            for name, edit, s, u in PAIRS if s in by_key and u in by_key]
    for host, h in record["hosts"].items():
        if h["cve"] not in cases:
            continue
        for rows in record["results"].get(host, {}).values():
            for cid, r in rows.items():
                c = record["cases"][h["cve"]][cid]
                r["operation"] = r["write"] = None
                if r["positive"] is not None:
                    ends = {e for a in sarif_results(sarif(r["result_key"])) for e in endpoints(a)}
                    r["operation"] = bool(ends & set(c["operation_sites"]))
                    r["write"] = bool(ends & set(c["write_sites"]))
    return record


# -- scores ----------------------------------------------------------------------------------------------------------

WANT = {"vulnerable": True, "target_negative": False}


def supported(case: Mapping) -> bool:
    return case.get("label_status") in SUPPORTED


def pairs(cases: Mapping[str, Mapping], label: str) -> list[tuple[str, str, str]]:
    """(name, safe case, vulnerable case) for each one-edit twin pair (`PAIRS`) LABEL calls safe and vulnerable."""
    by_key = {tuple(c["key"]): cid for cid, c in cases.items()}
    return [(name, by_key[s], by_key[u]) for name, _, s, u in PAIRS if s in by_key and u in by_key
            and cases[by_key[s]][label] == "target_negative" and cases[by_key[u]][label] == "vulnerable"]


def pairs_supported(record: Mapping) -> bool:
    """Whether every member of every one-edit pair in RECORD carries a supported label. The twins' labels were pending
    until the user accepted them (D-071); until then, pair completion is agreement with provisional labels."""
    return all(supported(cs[cid]) for cs in record["cases"].values() for label in LABELS
               for _, s, u in pairs(cs, label) for cid in (s, u))


def score(verdicts: Mapping[str, bool | None], cases: Mapping[str, Mapping], label: str,
          keep: Callable[[Mapping], bool] = lambda c: True) -> dict:
    """Under LABEL, on the cases KEEP selects: vulnerable cases alerted, safe cases alerted, errors; and complete
    one-edit twin pairs (over all cases). An error is neither an alert nor quiet, so a pair with one is never
    complete."""
    mine = [cid for cid in verdicts if keep(cases[cid])]
    vuln = [cid for cid in mine if cases[cid][label] == "vulnerable"]
    safe = [cid for cid in mine if cases[cid][label] == "target_negative"]
    ps = [p for p in pairs(cases, label) if p[1] in verdicts and p[2] in verdicts]
    complete = [name for name, s, u in ps if verdicts[s] is False and verdicts[u] is True]
    return {"vulnerable_alerted": sum(verdicts[c] is True for c in vuln), "vulnerable": len(vuln),
            "safe_alerted": sum(verdicts[c] is True for c in safe), "safe": len(safe),
            "errors": sum(verdicts[c] is None for c in mine),
            "complete_pairs": len(complete), "pairs": len(ps),
            "incomplete": [name for name, _, _ in ps if name not in complete]}


def _verdicts(record: Mapping, host: str, arm: str, key: str) -> dict:
    return {k: v.get(key) for k, v in record["results"].get(host, {}).get(arm, {}).items()}


def decided(record: Mapping, arm: str, label: str, key: str, keep: Callable[[Mapping], bool] = supported
            ) -> tuple[int, int]:
    """(slot-decided host-case verdicts among the cases KEEP selects, how many ARM gets right under LABEL). A
    verdict is slot-decided when the arms that returned one include both an alert and a quiet verdict (REF-011)."""
    n = right = 0
    for host, h in record["hosts"].items():
        cases = record["cases"][h["cve"]]
        for cid, r in record["results"].get(host, {}).get(arm, {}).items():
            values = {_verdicts(record, host, a, key).get(cid) for a in record["arms"]} - {None}
            if keep(cases[cid]) and values == {True, False}:
                n += 1
                right += r.get(key) is WANT.get(cases[cid][label])
    return n, right


def restoration(record: Mapping) -> dict:
    """How far the host with its own component (`restored`) reproduces the untouched `original` (S6-008): only
    host-cases where both returned verdicts are compared; the rest are counted as unavailable (REF-011)."""
    out = dict.fromkeys(("same", "differ", "unavailable", "site_same", "site_differ"), 0)
    for host in record["hosts"]:
        res = record["results"].get(host, {})
        for cid, r in res.get("original", {}).items():
            s = res.get("restored", {}).get(cid)
            if s is None or r["positive"] is None or s["positive"] is None:
                out["unavailable"] += 1
                continue
            same = all(r.get(k) == s.get(k) for k in (*LEVELS.values(), *DIAGNOSTIC.values()))
            out["same" if same else "differ"] += 1
            if "sites" in r and "sites" in s:
                out["site_same" if r["sites"] == s["sites"] else "site_differ"] += 1
    return out


def edit_size(a: Path, b: Path) -> dict:
    """Java files, and lines in them, that differ between two source trees, with the changed lines (`diff`, "+" or
    "-" and the stripped line); "unavailable" if a tree cannot be read."""
    if not (a.is_dir() and b.is_dir()):
        return {"files": None, "added": None, "removed": None, "diff": [], "unavailable": True}
    files = {p.relative_to(a) for p in a.rglob("*.java")} | {p.relative_to(b) for p in b.rglob("*.java")}
    changed, diff = 0, []
    for f in sorted(files):
        ta, tb = ((r / f).read_text(errors="replace").splitlines() if (r / f).exists() else [] for r in (a, b))
        if ta != tb:
            changed += 1
            diff += [line[0] + line[1:].strip() for line in difflib.unified_diff(ta, tb, lineterm="", n=0)
                     if line[:1] in "+-" and not line.startswith(("+++", "---"))]
    return {"files": changed, "added": sum(d.startswith("+") for d in diff),
            "removed": sum(d.startswith("-") for d in diff), "diff": diff[:40]}


# -- fixtures --------------------------------------------------------------------------------------------------------

FIXTURE_ARMS = ("none", "builtin", "reference_cve", "reference_strict")
_EXPECT = re.compile(r"//\s*expect:\s*(alert|quiet)(?:;\s*strict:\s*(alert|quiet))?")


def expectations(source: str) -> dict[str, tuple[str, str]]:
    """Line (as a string, as JSON keeps it) -> (verdict under label_cve, under label_strict), from the fixture's
    `// expect:` comments."""
    out = {}
    for i, line in enumerate(source.splitlines(), 1):
        if m := _EXPECT.search(line):
            out[str(i)] = (m.group(1), m.group(2) or m.group(1))
    return out


def fixture_library(arm: str) -> str:
    """A probe host's slot for ARM: the rule, or the rule's predicate stubbed (`none`) or reduced to CodeQL's built-in
    sanitizer (`builtin`), as `components` does it for a host's component."""
    if arm in ("reference_cve", "reference_strict"):
        return library(arm == "reference_strict")
    return {"none": without_component, "builtin": builtin_only}[arm](library(False))


def fixture_check(runner, out: Path, names: Sequence[str] = FIXTURE_NAMES) -> dict:
    """Each fixture's probe host on its program in every fixture arm: per marked use, whether an alert ends on its
    line; per method with a marked use, whether an alert's location or flow step lies in it (QLCoder's rule)."""
    from lwt.codeql_runner import DbSpec
    from lwt.provenance import tree_digest
    record = {}
    for name in names:
        src = FIXTURES / name / "src"
        (java,) = src.glob("*.java")
        text = java.read_text()
        db = runner.create_db(src, DbSpec(source_digest=tree_digest(src, symlinks="record"),
                                          build_recipe={"dependency_network": "none", "runner": "host"}))
        expected = expectations(text)
        spans = {m: target_spans(src, [f"{java.name}::{m}"])[java.name]
                 for m in sorted(set(re.findall(r"^\s*static \w+ (\w+)\(", text, flags=re.M)))}
        methods = {m: s for m, s in spans.items() if any(lo <= int(line) <= hi for line in expected for lo, hi in s)}
        arms = {}
        for arm in FIXTURE_ARMS:
            lib = out / name / f"{arm}.qll"
            lib.parent.mkdir(parents=True, exist_ok=True)
            lib.write_text(fixture_library(arm))
            res = runner.analyze(db, assemble(FIXTURES / name / "query" / "probe.ql", lib, out / name / arm))
            alerts = sarif_results(res.sarif_path)
            ends = {e for a in alerts for e in endpoints(a)}
            touched = {int(s.rsplit(":", 1)[1]) for a in alerts for s in _all_locations(a)}
            arms[arm] = {"result_key": res.key, "endpoints": sorted(ends),
                         "uses": {line: "alert" if f"{java.name}:{line}" in ends else "quiet" for line in expected},
                         "methods": {m: "alert" if any(lo <= t <= hi for t in touched for lo, hi in s) else "quiet"
                                     for m, s in methods.items()}}
        expected_methods = {m: tuple("alert" if any(lo <= int(line) <= hi and v[i] == "alert"
                                                    for line, v in expected.items() for lo, hi in s) else "quiet"
                                     for i in (0, 1)) for m, s in methods.items()}
        record[name] = {"db": db.key, "source_sha256": file_sha256(java), "expected": expected,
                        "expected_methods": expected_methods, "arms": arms}
    return record


def fixture_agreement(fixture: Mapping, arm: str, label_index: int) -> dict:
    """Uses and methods on which ARM gives the verdict the fixture expects under its label (0: cve, 1: strict)."""
    uses = fixture["arms"][arm]["uses"]
    methods = fixture["arms"][arm]["methods"]
    wrong = [line for line, v in fixture["expected"].items() if uses[line] != v[label_index]]
    wrong_methods = [m for m, v in fixture["expected_methods"].items() if methods[m] != v[label_index]]
    return {"uses": len(uses), "wrong_uses": wrong, "methods": len(methods), "wrong_methods": wrong_methods}


# -- the report ------------------------------------------------------------------------------------------------------

ARM_NAMES = {"none": "none", "builtin": "built-in only", "reference_cve": "reference (cve)",
             "reference_strict": "reference (strict)", "restored": "restored (own component)",
             "original": "original (untouched)"}
VERDICT = {True: "alert", False: "quiet", None: "error"}
_NOTES_DIGEST = re.compile(r"<!--\s*record sha256:\s*([0-9a-f]{64})\s*-->")


def scored(record: Mapping) -> bool:
    """Whether RECORD has every verdict the report needs: each row a verdict at the operation and the target-method
    writes, each case a label status. A record written before operation scoring has none (REF-013)."""
    rows = [r for h in record["results"].values() for x in h.values() for r in x.values()]
    cases = [c for cs in record["cases"].values() for c in cs.values()]
    return all("operation" in r and "write" in r for r in rows) and all("label_status" in c for c in cases)


def report(record: Mapping, fixture: Mapping | None, out: Path = REPORT, record_sha256: str | None = None) -> Path:
    """reports/memory/reference_rule.md and .csv from an evaluation record and, if given, a fixture record. Every
    number is computed from them. The hand-written reference_rule_notes.md beside the report is included only if it
    names this record's digest (RECORD_SHA256). A record without operation verdicts is refused, never scored as if
    they were all missing: `rescore` adds them from its saved SARIF (REF-013)."""
    if not scored(record):
        raise SystemExit(f"{record.get('path', 'the record')} predates operation scoring or label statuses; run "
                         "`python -m lwt.reference_rule rescore --record RECORD` and report the rescored record")
    rows = sum(len(x) for h in record["results"].values() for x in h.values())
    errors = sum(r["error_kind"] is not None for h in record["results"].values() for x in h.values() for r in x.values())
    statuses: dict[str, int] = {}
    for cs in record["cases"].values():
        for c in cs.values():
            statuses[c.get("label_status", "unknown")] = statuses.get(c.get("label_status", "unknown"), 0) + 1
    lines = ["# The hand-written reference rule in the protection slot", "",
             "Generated by `python -m lwt.reference_rule report` from the records listed at the end. The rule is "
             "`src/lwt/reference_rule.qll`, D-064's hand-written arm. It is a positive control for the slot, not a "
             "ceiling: it shows what one correct, hand-written protection rule achieves inside these frozen hosts, "
             "on development cases whose labels it was written against. Each host query is frozen, and only its "
             "protection slot (`ContainmentGuard.qll`, `isContainmentGuarded`) changes. The arms are:",
             "- `none`: the slot is stubbed;",
             "- `built-in only`: CodeQL's `PathInjectionSanitizer`;",
             "- `reference (cve)`: the rule;",
             "- `reference (strict)`: the rule's strict variant, which also requires a separator-terminated prefix "
             "or `Path.startsWith`;",
             "- `restored`: the host with its own component;",
             "- `original`: the untouched query. For a pilot host, that is the same frozen query. For a construction "
             "host, it is the seed query the component was extracted from.", "",
             "Verdicts. The **method** level is QLCoder's rule, kept for the historical benchmark: an alert's location "
             "or flow step lies in a target method. The **operation** level counts an alert only if its endpoint (its "
             "location, or the last step of a code flow) is on the subject's designated operation (`OPERATIONS`, the "
             "Stage 6 protocol's): zip4j's regular-file write in `UnzipEngine.getOutputStream`, plexus-archiver's "
             "`new FileOutputStream( f )` in `extractFile`, and the oracle probes' file write. The **target-method "
             "writes** are a diagnostic: zip4j's directory `mkdirs`, plexus-archiver's four writes.", "",
             "Labels: `label_cve` is the CVE's own attack `../x` and is primary. `label_strict` adds the sibling "
             "`../<dest>-evil/x` and is secondary. A reference version takes the labels of its unchanged rebuild "
             "(T00); the probes are the oracle's programs, labelled by running them. Correctness is claimed only on "
             f"supported labels (statuses {', '.join(SUPPORTED)}). The one-edit twins (T07F, T08F, T09F, T04B) are "
             "the Stage 6 protocol's (branch `s6-scoring`) and "
             + ("every pair's members carry supported labels, so pair completion is correctness on supported labels, "
                "reported apart." if pairs_supported(record) else
                "their labels are pending, so every pair has a pending member: pair completion is agreement with "
                "provisional labels, reported apart."), "",
             "A twin pair is the rebuilt fixed version T00 with T07F, T08F or T09F, or the helper T04 with T04B. It "
             "counts under a label that calls its members safe and vulnerable, and is complete when the safe one is "
             "quiet and the vulnerable one alerted. An error is never an alert, a quiet verdict or a complete pair. "
             "These are development data: numbers, not accuracy claims.",
             "", "## This run", "",
             f"{len(record['hosts'])} hosts, {len(record['arms'])} arms, {rows} host-arm-case rows, {errors} errors. "
             "Cases per subject: " + ", ".join(f"{cve} {len(cs)}" for cve, cs in record["cases"].items()) + ". "
             "Label statuses: " + ", ".join(f"{k} {v}" for k, v in sorted(statuses.items())) + "."]
    derived = record.get("derived_from")
    if derived:
        lines += ["", f"The verdicts at the operation and the target-method writes, the label statuses and the pairs' "
                  f"edits were added by `rescore` from the saved SARIF of record `{derived['path']}` (sha256 "
                  f"{derived['sha256'][:16]}); its analyses ran with rule sha256 {derived['rule_sha256'][:16]}. "
                  + ("The rule's code is unchanged since; only its comments differ."
                     if record.get("rule_code_unchanged") else "The rule's code has changed since.")]
    lines += [""] + _drops(record) + _decided_table(record) + _summary(record)
    notes = out.with_name(f"{out.name}_notes.md")
    if notes.exists():
        text = notes.read_text()
        m = _NOTES_DIGEST.search(text)
        if m and record_sha256 and m.group(1) == record_sha256:
            lines += [_NOTES_DIGEST.sub("", text).strip(), ""]
        else:
            lines += [f"Hand-written notes (`{notes.name}`) omitted: they interpret record "
                      f"{m.group(1)[:16] if m else 'unknown'}, not this one ({(record_sha256 or 'unknown')[:16]}).", ""]
    lines += _per_host(record) + _pair_tables(record) + _wrong_cases(record) + _restored_vs_original(record)
    if fixture:
        lines += _fixture_section(fixture)
    lines += ["## Records", "", f"- Evaluation: `{record.get('path', '')}` (sha256 {(record_sha256 or '')[:16]}; "
              f"{record.get('at', '')}; code {(record.get('code') or {}).get('commit', '')[:12]}, rule sha256 "
              f"{record.get('rule_sha256', '')[:16]})."]
    if fixture:
        lines.append(f"- Fixtures: `{fixture.get('path', '')}` ({fixture.get('at', '')}; rule sha256 "
                     f"{fixture.get('rule_sha256', '')[:16]}).")
    lines.append(f"- Every prediction: `{out.with_suffix('.csv').name}`, beside this file.")
    lines.append("- Commands: `python -m lwt.reference_rule evaluate` (or `rescore --record RECORD` for an earlier "
                 "record), `python -m lwt.reference_rule fixture`, then `python -m lwt.reference_rule report --record "
                 "RECORD --fixture FIXTURE`.")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.with_suffix(".md").write_text("\n".join(lines) + "\n")
    _write_csv(record, out.with_suffix(".csv"))
    return out.with_suffix(".md")


def _short(host: str) -> str:
    """t-CVE-2018-1002202-claude-sonnet-5-5-20261113-104839 -> t-2202-sonnet55-104839."""
    parts = host.split("-")
    return f"{parts[0]}-{parts[3][-4:]}-{'sonnet55' if 'sonnet' in host else 'sol61'}-{parts[-1]}"


def _drops(record: Mapping) -> list[str]:
    """Families the challenge generator could not apply to a subject, with its reasons (lwt.challenges)."""
    from lwt.challenges import SUBJECTS
    rows = [f"- {cve} {family}: {why}" for cve in record["cases"] for family, why in
            (SUBJECTS[cve].dropped.items() if cve in SUBJECTS else [])]
    return (["Families not generated for a subject, and why:", "", *rows, ""] if rows else [])


def _decided_table(record: Mapping) -> list[str]:
    def pending(c: Mapping) -> bool:
        return c.get("label_status") == "pending"
    lines = ["## Slot-decided verdicts", "",
             "A host-case verdict is slot-decided when the arms that returned a verdict on it include both an alert "
             "and a quiet verdict, so a change of slot alone changed it. Per arm: slot-decided verdicts it gets right "
             "under the label, on supported labels, and apart on pending labels (agreement, not correctness).", "",
             "| Arm | Label | Method: right (supported) | Operation: right (supported) | Method: agrees (pending) | "
             "Operation: agrees (pending) |", "|---|---|---|---|---|---|"]
    for arm in record["arms"]:
        for label in LABELS:
            cells = [f"{r}/{n}" for keep in (supported, pending) for key in LEVELS.values()
                     for n, r in [decided(record, arm, label, key, keep)]]
            lines.append(f"| {ARM_NAMES[arm]} | {label} | {cells[0]} | {cells[1]} | {cells[2]} | {cells[3]} |")
    return lines + [""]


def _totals(record: Mapping, arm: str, label: str, key: str, keep: Callable[[Mapping], bool]) -> dict:
    tot = dict.fromkeys(("complete_pairs", "pairs", "vulnerable_alerted", "vulnerable", "safe_alerted", "safe",
                         "errors"), 0)
    for host, h in record["hosts"].items():
        v = _verdicts(record, host, arm, key)
        if v:
            s = score(v, record["cases"][h["cve"]], label, keep)
            for k in tot:
                tot[k] += s[k]
    return tot


def _summary(record: Mapping) -> list[str]:
    """Totals over hosts, per arm, on supported labels: alerts on vulnerable and safe cases."""
    lines = ["## Summary over the hosts, supported labels", "",
             f"{len(record['hosts'])} hosts. Per arm, summed over hosts, on cases with supported labels: vulnerable "
             "cases alerted and safe cases alerted, at the method level and at the operation.", "",
             "| Arm | Label | Method: vulnerable | Method: safe | Operation: vulnerable | Operation: safe | Errors |",
             "|---|---|---|---|---|---|---|"]
    for arm in record["arms"]:
        for label in LABELS:
            cells, errors = [], 0
            for key in LEVELS.values():
                t = _totals(record, arm, label, key, supported)
                cells += [f"{t['vulnerable_alerted']}/{t['vulnerable']}", f"{t['safe_alerted']}/{t['safe']}"]
                errors = t["errors"]
            lines.append(f"| {ARM_NAMES[arm]} | {label} | {' | '.join(cells)} | {errors} |")
    return lines + [""]


def _per_host(record: Mapping) -> list[str]:
    lines = []
    known = pairs_supported(record)
    for label in LABELS:
        lines += [f"## Per host and arm, {label}", "",
                  "Supported labels: vulnerable cases alerted and safe cases alerted, at the method level and at the "
                  "operation. " + ("Pairs: complete one-edit pairs, whose members' labels are all supported." if known
                                   else "Pending twins: complete one-edit pairs (agreement with provisional labels)."),
                  "",
                  "| Host | CVE | Arm | Method: vulnerable | Method: safe | Operation: vulnerable | Operation: safe | "
                  + ("Pairs, method | Pairs, operation" if known else
                     "Pairs, method (pending) | Pairs, operation (pending)") + " | Errors |",
                  "|---|---|---|---|---|---|---|---|---|---|"]
        for host, h in record["hosts"].items():
            for arm in record["arms"]:
                cells, pair_cells, errors = [], [], 0
                for key in LEVELS.values():
                    v = _verdicts(record, host, arm, key)
                    if not v:
                        break
                    s = score(v, record["cases"][h["cve"]], label, supported)
                    cells += [f"{s['vulnerable_alerted']}/{s['vulnerable']}", f"{s['safe_alerted']}/{s['safe']}"]
                    pair_cells.append(f"{s['complete_pairs']}/{s['pairs']}")
                    errors += 0 if key != "positive" else sum(x is None for x in v.values())
                if not cells:
                    lines.append(f"| {_short(host)} | {h['cve']} | {ARM_NAMES[arm]} | slot not defined ||||||||")
                    continue
                lines.append(f"| {_short(host)} | {h['cve']} | {ARM_NAMES[arm]} | {' | '.join(cells)} | "
                             f"{' | '.join(pair_cells)} | {errors} |")
        lines.append("")
    return lines


def _pair_tables(record: Mapping) -> list[str]:
    known = pairs_supported(record)
    lines = ["## One-edit twin pairs" + ("" if known else ": agreement with the pending twin labels"), "",
             "Summed over hosts: complete pairs at the method level, at the operation, and at the target-method "
             "writes (diagnostic). "
             + ("Every pair's members carry supported labels." if known else
                "Every pair has a pending member, so these are agreement with provisional labels, not correctness."),
             "",
             "| Arm | Label | Method | Operation | Target-method writes (diagnostic) |", "|---|---|---|---|---|"]
    for arm in record["arms"]:
        for label in LABELS:
            cells = []
            for key in (*LEVELS.values(), *DIAGNOSTIC.values()):
                t = _totals(record, arm, label, key, lambda c: True)
                cells.append(f"{t['complete_pairs']}/{t['pairs']}")
            lines.append(f"| {ARM_NAMES[arm]} | {label} | {' | '.join(cells)} |")
    lines += ["", "The pairs per subject, with the labels under which they count and the edit each makes, as measured "
              "when the record was written (stored in it).", "",
              "| CVE | Pair | Named edit | Safe | Vulnerable | Counts under | Files, lines +/- | Changed lines |",
              "|---|---|---|---|---|---|---|---|"]
    for cve, ps in record.get("pairs", {}).items():
        cases = record["cases"][cve]
        for p in ps:
            under = [label for label in LABELS if any(q[0] == p["name"] for q in pairs(cases, label))]
            size = ("unavailable" if p.get("unavailable") else f"{p['files']}, +{p['added']}/-{p['removed']}")
            changed = "<br>".join(f"`{d}`" for d in p.get("diff", [])[:6]) or "-"
            lines.append(f"| {cve} | {p['name']} | {p['edit']} | {' '.join(p['safe'])} | {' '.join(p['vulnerable'])} | "
                         f"{', '.join(under) or '-'} | {size} | {changed} |")
    return lines + [""]


def _agreement(record: Mapping, host: str, cid: str, keys: Sequence[str]) -> str:
    """Whether the arms that returned a verdict on CID agree on it at every level in KEYS, and how many returned one;
    unavailable when fewer than two did (REF-005)."""
    values = [[_verdicts(record, host, a, k).get(cid) for a in record["arms"]] for k in keys]
    n = min(sum(v is not None for v in vs) for vs in values)
    if n < 2:
        return f"unavailable ({n} of {len(record['arms'])} arms returned a verdict)"
    agree = all(len(set(vs) - {None}) == 1 for vs in values)
    return f"{'yes' if agree else 'no'} ({n} of {len(record['arms'])} arms)"


def _wrong_cases(record: Mapping) -> list[str]:
    """Where the reference arms' returned verdicts differ from their own label, per host, at the method level or the
    operation: errors on supported labels, and apart, disagreements with pending labels (REF-010). A failed analysis
    returns no verdict, so it is in neither table; it stays in the error counts."""
    head = "| Host | Arm | Case | Program | Label | Method | Operation | Tested arms agree |"
    supported_rows, pending_rows = [], []
    for host, h in record["hosts"].items():
        cases = record["cases"][h["cve"]]
        for arm, label in (("reference_cve", "label_cve"), ("reference_strict", "label_strict")):
            for cid, r in record["results"].get(host, {}).get(arm, {}).items():
                want = WANT.get(cases[cid][label])
                wrong = [key for key in LEVELS.values() if r.get(key) is not None and r.get(key) is not want]
                status = cases[cid].get("label_status")
                if want is not None and wrong and (supported(cases[cid]) or status == "pending"):
                    row = (f"| {_short(host)} | {ARM_NAMES[arm]} | {cid} | {' '.join(cases[cid]['key'])} | "
                           f"{cases[cid][label]} | {VERDICT[r['positive']]} | {VERDICT[r.get('operation')]} | "
                           f"{_agreement(record, host, cid, wrong)} |")
                    (supported_rows if supported(cases[cid]) else pending_rows).append(row)
    return ["## Cases the reference rule gets wrong", "",
            "On supported labels, under the arm's own label: label_cve for the cve variant, label_strict for the strict "
            "one. On a safe case, `alert` is a false alarm; on a vulnerable case, `quiet` is a miss. `Tested arms agree` "
            "says whether every arm that returned a verdict gave this one, and how many did (unavailable below two); "
            "another slot might still change it.",
            "", head, "|---|---|---|---|---|---|---|---|", *supported_rows, "",
            "## Disagreements with provisional labels", "",
            "The same, on cases whose labels are pending: disagreements with provisional labels, not errors.", "",
            head, "|---|---|---|---|---|---|---|---|", *pending_rows, ""]


def _restored_vs_original(record: Mapping) -> list[str]:
    """Whether the host with its own component reproduces the untouched query (review S6-008)."""
    r = restoration(record)
    lines = ["## Restored slot against the untouched original", "",
             f"Where both returned verdicts, `restored` gives `original`'s verdicts on {r['same']} of "
             f"{r['same'] + r['differ']} host-cases (every level); {r['unavailable']} host-cases lack a verdict from "
             f"one of them. Alert locations agree on {r['site_same']} of {r['site_same'] + r['site_differ']} "
             "reference versions. A construction host's original is the seed query its component was extracted "
             "from.", "",
             "| Host | Case | Same locations | Only in original | Only in restored |", "|---|---|---|---|---|"]
    for host in record["hosts"]:
        res = record["results"].get(host, {})
        for cid in ("reference-vulnerable", "reference-fixed"):
            a, b = (res.get(arm, {}).get(cid, {}) for arm in ("original", "restored"))
            if "sites" not in a or "sites" not in b:
                lines.append(f"| {_short(host)} | {cid} | not compared (an error or an arm not run) | | |")
                continue
            only_a, only_b = sorted(set(a["sites"]) - set(b["sites"])), sorted(set(b["sites"]) - set(a["sites"]))
            lines.append(f"| {_short(host)} | {cid} | {'yes' if not (only_a or only_b) else 'no'} | "
                         f"{', '.join(only_a) or '-'} | {', '.join(only_b) or '-'} |")
    return lines + [""]


def _fixture_section(fixture: Mapping) -> list[str]:
    lines = ["## Fixtures: per use", "",
             "Each fixture is one program, built as its own database, whose uses are marked with the verdict a "
             "correct rule gives them (`// expect:`), run by a minimal host with the slot as its only barrier "
             "(`query/probe.ql`). `REF-TWO-WRITES`: entry names to modelled file operations, one value reaching "
             "guarded and unguarded writes. `REF-SAME-VALUE`: the review's cases (REF-001 to REF-003) of validators "
             "that throw, values that change, rebuilt paths and prefixes that name no destination."]
    for name, fx in fixture["fixtures"].items():
        arms = [a for a in FIXTURE_ARMS if a in fx["arms"]]
        head = " | ".join(ARM_NAMES[a] for a in arms)
        agree = {a: fixture_agreement(fx, a, 1 if a == "reference_strict" else 0) for a in ("reference_cve",
                                                                                              "reference_strict")}
        lines += ["", f"### {name}", "",
                  "Under its own label, reference (cve) gives the expected verdict on "
                  f"{agree['reference_cve']['uses'] - len(agree['reference_cve']['wrong_uses'])} of "
                  f"{agree['reference_cve']['uses']} uses and reference (strict) on "
                  f"{agree['reference_strict']['uses'] - len(agree['reference_strict']['wrong_uses'])} of "
                  f"{agree['reference_strict']['uses']}"
                  + (f"; wrong: {agree['reference_cve']['wrong_uses']} (cve), "
                     f"{agree['reference_strict']['wrong_uses']} (strict)."
                     if agree['reference_cve']['wrong_uses'] or agree['reference_strict']['wrong_uses'] else "."),
                  "", "Per use (an alert ends on the use's line):", "",
                  f"| Line | Expected (cve) | Expected (strict) | {head} |", "|---|---|---|" + "---|" * len(arms)]
        for line, (cve, strict) in sorted(fx["expected"].items(), key=lambda kv: int(kv[0])):
            lines.append(f"| {line} | {cve} | {strict} | " + " | ".join(fx["arms"][a]["uses"][line] for a in arms)
                         + " |")
        lines += ["", "Per method (QLCoder's rule):", "", f"| Method | Expected (cve) | Expected (strict) | {head} |",
                  "|---|---|---|" + "---|" * len(arms)]
        for m, (cve, strict) in fx["expected_methods"].items():
            lines.append(f"| {m} | {cve} | {strict} | " + " | ".join(fx["arms"][a]["methods"][m] for a in arms) + " |")
    return lines + [""]


def _write_csv(record: Mapping, path: Path) -> None:
    with path.open("w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["host", "cve", "arm", "case", "base_or_kind", "family_or_version", "label_cve", "label_strict",
                    "label_status", "method_level", "operation", "target_method_writes", "positive_with_sink",
                    "error_kind", "result_key"])
        for host, h in record["hosts"].items():
            for arm, rows in record["results"].get(host, {}).items():
                for cid, r in rows.items():
                    c = record["cases"][h["cve"]][cid]
                    w.writerow([host, h["cve"], arm, cid, *c["key"], c["label_cve"], c["label_strict"],
                                c.get("label_status"), r["positive"], r.get("operation"), r.get("write"),
                                r["positive_with_sink"], r["error_kind"], r["result_key"]])


# -- commands --------------------------------------------------------------------------------------------------------

def _stamp() -> str:
    return datetime.now().astimezone().strftime("%Y%m%d-%H%M%S")


def _write_once(path: Path, data: Mapping) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x") as f:
        f.write(json.dumps(data, indent=2, default=str) + "\n")


def _all_cases(paths: LwtPaths, runner, cve: str) -> list[Case]:
    from lwt.refine_run import load_cases
    return [c for group in load_cases(paths, runner, cve) for c in group] + twin_cases(paths, cve)


def _evaluate_command(args, paths: LwtPaths) -> Path:
    from lwt.codeql_runner import CodeQLRunner
    from lwt.process import cve_lock
    from lwt.refine_run import case_row
    code = code_state(REPO_ROOT)
    every = hosts(paths)
    chosen = {h: every[h] for h in (args.host or every)}
    arms = args.arm or list(ARMS)
    root = paths.data / "data" / "reference_rule" / _stamp()
    runner = CodeQLRunner(paths, paths.tools / "codeql-2.22.2" / "codeql")
    record = {"decision": "D-064 (hand-written reference rule)", "code": code, "rule_sha256": file_sha256(RULE),
              "path": str(root / "record.json"), "arms": arms, "hosts": {}, "results": {}, "cases": {}, "pairs": {}}
    for cve in sorted({v[0] for v in chosen.values()}):
        with cve_lock(cve, paths.data):
            part = evaluate({h: v for h, v in chosen.items() if v[0] == cve}, arms, {cve: _all_cases(paths, runner, cve)},
                            partial(case_row, runner), lambda key: runner.result_root / key / "results.sarif",
                            root / "packs", workers=args.workers)
        for k in ("hosts", "results", "cases", "pairs"):
            record[k] |= part[k]
    record["at"] = datetime.now().astimezone().isoformat(timespec="seconds")
    _write_once(root / "record.json", record)
    return root / "record.json"


def _evaluated_rule(record: Mapping) -> str | None:
    """The reference library a record's analyses used, from the pack of a frozen reference (cve) query."""
    from lwt.qlfiles import pack_root
    for h in record["hosts"].values():
        query = h["packs"].get("reference_cve")
        if query and (pack_root(Path(query)) / "ContainmentGuard.qll").exists():
            return (pack_root(Path(query)) / "ContainmentGuard.qll").read_text()
    return None


def record_cases(paths: LwtPaths, record: Mapping) -> dict[str, list[Case]]:
    """RECORD's cases rebuilt from what it stores (kind, source) and the current label files, without databases: what
    `augment` needs, read without CodeQL (REF-015). A probe's label is its oracle family's. Every recorded
    developmental, final or twin case needs its review row; any that lacks one is named and nothing is written."""
    from lwt.oracle import FAMILIES
    out = {}
    for cve, cases in record["cases"].items():
        rows: dict = {}
        for name in (f"{cve}.labels.csv", f"{cve}.twins.labels.csv"):
            if (paths.private_evaluation / name).exists():
                with (paths.private_evaluation / name).open() as f:
                    rows |= {r["challenge_id"]: r for r in csv.DictReader(f)}
        missing = sorted(cid for cid, c in cases.items() if c["kind"] in ("developmental", "final", "twin")
                         and cid not in rows)
        if missing:                         # a missing label file would silently drop cases and pairs (REF-015)
            raise SystemExit(f"{cve}: no review row for recorded case(s) {', '.join(missing)} in "
                             f"{paths.private_evaluation}/{cve}.labels.csv or {cve}.twins.labels.csv")
        out[cve] = [Case(cid, c["kind"], Path(c["source"]), None, (), (),
                         FAMILIES[cid.split("-", 1)[1]][0] == "vulnerable" if c["kind"] == "probe" else
                         cid == "reference-vulnerable" if c["kind"] == "reference" else None, rows.get(cid))
                    for cid, c in cases.items()]
    return out


def _rescore_command(args, paths: LwtPaths) -> Path:
    """A new record from RECORD and its saved SARIF (no CodeQL, no database): `augment` with the current code."""
    old = json.loads(args.record.read_text())
    evaluated = _evaluated_rule(old)
    out = args.record.with_name(f"rescored-{_stamp()}.json")
    record = augment(json.loads(args.record.read_text()), record_cases(paths, old),
                     lambda key: paths.cache / "codeql-results" / key / "results.sarif")
    record |= {"path": str(out), "at": datetime.now().astimezone().isoformat(timespec="seconds"),
               "code": code_state(REPO_ROOT), "rule_sha256": file_sha256(RULE),
               "rule_code_unchanged": evaluated is not None and rule_code(evaluated) == rule_code(library(False)),
               "derived_from": {"path": str(args.record), "sha256": file_sha256(args.record), "at": old.get("at"),
                                "code": old.get("code"), "rule_sha256": old.get("rule_sha256")}}
    _write_once(out, record)
    return out


def _fixture_command(paths: LwtPaths) -> Path:
    from lwt.codeql_runner import CodeQLRunner
    runner = CodeQLRunner(paths, paths.tools / "codeql-2.22.2" / "codeql")
    root = paths.data / "data" / "reference_rule" / f"fixture-{_stamp()}"
    record = {"at": datetime.now().astimezone().isoformat(timespec="seconds"), "code": code_state(REPO_ROOT),
              "rule_sha256": file_sha256(RULE), "path": str(root / "fixture.json"),
              "fixtures": fixture_check(runner, root / "packs")}
    _write_once(root / "fixture.json", record)
    return root / "fixture.json"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    ev = sub.add_parser("evaluate")
    ev.add_argument("--host", action="append", choices=[*PILOT, *CONSTRUCTION])
    ev.add_argument("--arm", action="append", choices=ARMS)
    ev.add_argument("--workers", type=int, default=8)
    rs = sub.add_parser("rescore")
    rs.add_argument("--record", type=Path, required=True)
    sub.add_parser("fixture")
    rep = sub.add_parser("report")
    rep.add_argument("--record", type=Path, required=True)
    rep.add_argument("--fixture", type=Path)
    args = ap.parse_args(argv)
    paths = LwtPaths.from_env()
    if args.cmd == "evaluate":
        print(_evaluate_command(args, paths))
    elif args.cmd == "rescore":
        print(_rescore_command(args, paths))
    elif args.cmd == "fixture":
        print(_fixture_command(paths))
    else:
        fixture = json.loads(args.fixture.read_text()) if args.fixture else None
        print(report(json.loads(args.record.read_text()), fixture, record_sha256=file_sha256(args.record)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
