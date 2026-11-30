"""Parity of the evaluator with the published numbers: reports/evaluate_parity.md (Stage 7).

    python -m lwt.evaluate --out DIR --parity reports/evaluate_parity.md [--skip CVE ...] [--stage6 DIR]

Every number in reports/STATUS.md, reports/memory/pilot.md, reports/memory/attribution_replay.md, reports/protocol_a/
and reports/replication/ is listed with its regenerated value and its source, mismatches first. Nothing is adjusted
to match: a number either equals the value computed from the artifacts, differs from it (MISMATCH), or is listed as
not checked, with the reason.
- A generated report is generated again from the artifacts by its own generator (lwt.memory_run.pilot_report and
  replay_text, scripts/variant_metrics.py, scripts/replication_table.py) and compared line by line in both directions,
  whole lines, outcome cells included (review S7-011): a published line differing from or missing in the
  regeneration, and a regenerated line missing from the report, are mismatches. The only exemptions are documented
  sections (pilot.md's labelling table, which reads private_evaluation/; a skipped subject's rows).
- A hand-written report's claims (`claims`) are templates of their stable wording, each {name} capturing one published
  value, so every value is bound to its category (review S7-005); the paper audit's subject table is checked cell by
  cell. A line's other numbers (`quantities`: numbers, after identifiers, dates, times, versions and code spans are
  taken out) are listed as not checked, with their section's reason (`UNCHECKED`).
- STATUS.md's usage table is compared, keyed and in both directions, with the ledger as of the time its heading gives
  (review S7-006).
Supporting regenerations (reports/gate_B.md, reports/calibration/summary.md, reports/memory/pilot_checks.txt,
reports/subjects.csv) give some of STATUS.md's values and are compared too, and the Stage 6 tables are replayed from
the exported selection alone (stage6_selection.json, its own labels included; reviews S7-014, S7-019): the prediction
count, the label views' pair and twin counts and every accepted-only decision must come out the same. Last, the tables
are made again while Python's audit hook records the files they open: summary.json's manifest must list every one,
and nothing else (reviews S7-012, S7-014, S7-020).

A comparison that needs a subject the run skips (--skip; `Facts.need`) is listed as not checked, with that reason, and
nothing of the subject is read (review S7-012).
"""

from __future__ import annotations

import contextlib
import csv
import difflib
import io
import json
import math
import re
import statistics
import sys
from collections import Counter, defaultdict
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from functools import cached_property
from pathlib import Path
from typing import Any

import yaml

from lwt.evaluate import VIEWS, Inputs, calibration_cve, cve_of, jsonl, read_csv, read_json, script

PUBLISHED = ("reports/STATUS.md", "reports/memory/pilot.md", "reports/memory/attribution_replay.md",
             "reports/protocol_a/README.md", "reports/protocol_a/replication_queries.md",
             "reports/replication/README.md", "reports/replication/results.md", "reports/replication/paper_audit.md")
SGT = "+08:00"


# -- numbers in text -------------------------------------------------------------------------------------------------

_STRIP = [re.compile(p, re.I if i else 0) for i, p in enumerate([
    r"`[^`]*`",                                                    # code spans: paths, commands, identifiers
    r"https?://\S+|\]\([^)]*\)",                                   # links
    r"\b[a-z]{1,6}-CVE-\S+|\bCVE-\d{4}-\d{4,7}\b|\b(?:19|20)\d{2}-\d{4,7}\b",   # run ids, CVE ids (also short)
    r"\b(?:CWE|SHA|FIX|ZT|GHSA)-[\w-]+|\bCWE \d+\.\d+",                 # CWE ids, digests, fixtures, advisories
    r"^\s*\d+\.\s|^\|\s*\d+(?=\s+[A-Z])",                              # list numbers, the stage table's numbers
    r"\b(?:C|ZS)-[0-9a-f]{6,}(?:@v\d+)?",                          # component and challenge ids
    r"\b(?:D|S\d|S6R|FAIR|FRZ|ENBL|TP|WP|SCORE)-\d+[a-z]?\b|\bS6-SCORE-\d+\b",   # decision and finding ids
    r"\b\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2})?(?:\.\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?",   # dates
    r"\b\d{1,2}:\d{2}(?::\d{2})?(?:\s?[–-]\s?\d{1,2}:\d{2})?",     # times and time ranges
    r"\b(?:mon|tue|wed|thu|fri|sat|sun)\w* \d{1,2}\b|\b\d{1,2}[–-]?\d{0,2} (?:nov|dec|oct|sep|aug|jan)\w*\b"
    r"|\b(?:nov|dec|oct|sep|aug|jan)\w* \d{1,2}\b",                # dates in words
    r"\bv?\d+\.\d+\.\d+(?:\.\d+)?\b|\bv\d+(?:[–-]v?\d+)?\b|@v\d+",  # versions
    r"\b(?=[0-9a-f]*[a-f])(?=[0-9a-f]*\d)[0-9a-f]{7,64}\b",        # hashes
    r"§\s?\d+(?:\.\d+)*|\b(?:tables?|fig\.?|app\.|appendix|stages?|rounds?|criterion|wave|step|part|item|items|"
    r"hypothes[ie]s|batch|phase|phases|iteration-|layer|draws?|replicate|order|line|lines|block|section|decision|"
    r"window|gate|label|rule|protocol)\s?\d+(?:\.\d+)?(?:\s?(?:–|-|to|and)\s?\d+)?\b",   # references to parts
    r"\b(?:claude|gpt|sonnet|haiku|opus|fable|gemini|o4)(?:-(?:code|sonnet|haiku|opus|fable|neon|codex|mini|pro))*"
    r"-\d+(?:[.-]\d+)*(?:-(?:sol|luna|astra|codex|mini|neon|pro))*\b(?:-\d{8})?"
    r"|\b(?:sonnet|haiku|opus|fable|gemini|gpt|claude code|codex) \d+(?:\.\d+)+\b"
    r"|\b(?:sonnet|haiku|opus|fable|gemini|gpt) \d\b(?![/\d.])",                             # models
    r"\b(?:T|E|H|M|N|K|P|Q)\d{1,2}[A-Z]?\b|\bT-[A-Z]\b|\b[NMK]=\d+\b|\bp\d\b",   # families, exercises, settings
    r":\d+(?:-\d+)?\b|\bL\d+\b",                                    # line references
    r"\b(?:199\d|20[0-3]\d)\b(?![,.]?\d|\s?%)",                         # years
    r"\b\d+(?:\.\d+)?\s?(?:GB|MB|KB|ms)\b",                         # sizes are kept below as quantities
    r"^\|\s*\d{6}\s*\|",                                            # the replay report's unit ids
])]
_KEEP_SIZES = re.compile(r"\b\d+(?:\.\d+)?\s?(?:GB|MB)\b")
_NUMBER = re.compile(r"(?<![\w.$-])\d[\d,]*(?:\.\d+)?(?:\s?%)?(?:st|nd|rd|th)?(?![\w])")


def quantities(line: str) -> list[str]:
    """The numbers in LINE that are quantities, in order: identifiers, dates, times, versions, references and code
    spans are taken out first (a heuristic; the parity report says which numbers it could not place)."""
    sizes = _KEEP_SIZES.findall(line)
    text = line
    for p in _STRIP:
        text = p.sub(" ", text)
    found = [re.sub(r"(?<=\d)(?:st|nd|rd|th)$", "", m.group(0).replace(",", "").replace(" ", "").replace("−", "-"))
             for m in _NUMBER.finditer(text)]
    return [n for n in found if n not in ("-",)] + [s.replace(" ", "") for s in sizes]


# -- rows ------------------------------------------------------------------------------------------------------------

@dataclass
class Row:
    report: str
    line: int
    text: str
    published: str
    regenerated: str
    source: str
    status: str                 # match | MISMATCH | not checked
    note: str = ""


def norm(x: Any) -> str:
    """A value as a published number reads: integers without separators, floats as given."""
    if isinstance(x, bool):
        return str(x)
    if isinstance(x, float) and x.is_integer():
        return str(int(x))
    return str(x).replace(",", "")


def clip(text: str, n: int = 110) -> str:
    text = text.strip().replace("|", "\\|")
    return text if len(text) <= n else text[:n - 1] + "…"


def csv_numbers(line: str) -> list[str]:
    """A CSV line's numeric cells."""
    return [c for c in next(csv.reader([line])) if re.fullmatch(r"\d+(?:\.\d+)?", c)]


def compare_regenerated(report: str, published: str, regenerate: Callable[[], str], source: str,
                        not_checked: Callable[[int, str], str | None] = lambda i, line: None) -> list[Row]:
    """compare_text against REGENERATE's text; when that needs a skipped subject, each published number is listed
    as not checked, with that reason (review S7-012)."""
    try:
        regenerated = regenerate()
    except SkippedSubject as e:
        return compare_text(report, published, published, source, lambda i, line: f"needs a skipped subject ({e})")
    return compare_text(report, published, regenerated, source, not_checked)


def compare_text(report: str, published: str, regenerated: str, source: str,
                 not_checked: Callable[[int, str], str | None] = lambda i, line: None,
                 quantities: Callable[[str], list[str]] = quantities) -> list[Row]:
    """A generated REPORT against its regeneration, in both directions (review S7-011): the lines are aligned
    (difflib), and a published line matches only if the regenerated line in its place is the same text, outcome
    cells included. A published line with no regenerated counterpart, and a regenerated line missing from the
    published report, are mismatches. Each row lists its line's numbers (QUANTITIES); a differing line without numbers
    is listed too. NOT_CHECKED(i, line) gives the reason a published line is not compared (a documented exemption), or
    None; "" leaves the line to another check."""
    pub, reg = published.splitlines(), regenerated.splitlines()
    rows = []

    def row(i: int | None, j: int | None) -> None:
        line, other = (pub[i] if i is not None else ""), (reg[j] if j is not None else "")
        if i is not None:
            why = not_checked(i, line)
            if why == "":
                return
            if why:
                if quantities(line):
                    rows.append(Row(report, i + 1, clip(line), ", ".join(quantities(line)), "", source,
                                    "not checked", why))
                return
        if i is not None and j is not None and line == other:
            if quantities(line):
                rows.append(Row(report, i + 1, clip(line), ", ".join(quantities(line)),
                                ", ".join(quantities(other)), source, "match"))
            return
        if i is None:
            rows.append(Row(report, 0, clip(other), "(no published line)", ", ".join(quantities(other)) or clip(other, 60),
                            source, "MISMATCH", "a regenerated line missing from the published report"))
        elif j is None:
            rows.append(Row(report, i + 1, clip(line), ", ".join(quantities(line)) or clip(line, 60), "(no line)",
                            source, "MISMATCH", "the published line is not regenerated"))
        else:
            rows.append(Row(report, i + 1, clip(line), ", ".join(quantities(line)) or clip(line, 60),
                            ", ".join(quantities(other)) or clip(other, 60), source, "MISMATCH",
                            f"regenerated line: {clip(other, 160)}"))

    for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(None, pub, reg, autojunk=False).get_opcodes():
        if tag == "equal":
            for k in range(i2 - i1):
                row(i1 + k, j1 + k)
            continue
        n = max(i2 - i1, j2 - j1)
        for k in range(n):
            row(i1 + k if i1 + k < i2 else None, j1 + k if j1 + k < j2 else None)
    return rows


# -- the facts, computed from the artifacts --------------------------------------------------------------------------

class SkippedSubject(Exception):
    """A regeneration needs a subject the run skips (--skip): its comparisons are listed as not checked, and nothing
    of that subject is read (review S7-012)."""


class Facts:
    """Values computed from the recorded artifacts, for the checks. A value that needs a skipped subject raises
    SkippedSubject before anything of it is read."""

    def __init__(self, inputs: Inputs, t: Mapping[str, Any]):
        self.inputs, self.t, self.reports = inputs, t, inputs.reports

    def need(self, group: str) -> None:
        """Raise SkippedSubject if GROUP (`subjects`) has a skipped subject."""
        if hit := sorted(c for c in self.subjects[group] if self.inputs.skipped(c)):
            raise SkippedSubject(", ".join(hit))

    @cached_property
    def subjects(self) -> dict[str, set[str]]:
        """The subjects whose records each group of regenerations reads: the pilot's units, the replication's and the
        calibration's runs, the Protocol A outputs (the label views)."""
        return {"pilot": {u["cve"] for u in jsonl(self.reports / "memory" / "pilot_units.jsonl")},
                "replication": {r["cve"] for r in jsonl(self.reports / "replication" / "qlcoder_runs.jsonl")},
                "calibration": {r["cve"] for r in jsonl(self.reports / "calibration" / "qlcoder_runs.jsonl")},
                "protocol A": {cve_of(p.stem) or calibration_cve(self.inputs, p.stem)
                               for p in (self.reports / "protocol_a").glob("*.csv")}}

    # generated reports ---------------------------------------------------------------------------------------------
    @cached_property
    def pilot_text(self) -> str:
        from lwt.budget import Ledger
        from lwt.memory_run import pilot_report, started
        self.need("pilot")
        paths = self.inputs.paths
        units = [u for u in self.t["runs"] if u["kind"] == "pilot_unit"]
        events = sorted((e for u in units for e in jsonl(paths.runs / u["run_id"] / "memory_events.jsonl")),
                        key=lambda e: (e["run_id"], e["seq"]))
        return pilot_report(paths, events, Ledger(paths.ledger, read_only=True), started(paths, self.inputs.skip),
                            reports=self.reports / "memory", labels=False)

    @cached_property
    def replay_text(self) -> str:
        from lwt.evaluate import offered_units
        from lwt.memory_run import REPLAY_RECORD, case_labels, replay_text
        from lwt.oracle import FAMILIES
        from lwt.refine_run import DEVELOPMENTAL, Case
        self.need("pilot")
        units = offered_units(self.inputs)
        labels, kinds = {}, {}
        for u in units:
            record = read_json(self.inputs.paths.runs / u["run_id"] / "memory" / REPLAY_RECORD) or {"results": []}
            ids = sorted({k for r in record["results"] for k in r["recorded"]})
            cases = []
            for cid in ids:
                if cid.startswith("reference-"):
                    cases.append(Case(cid, "reference", None, None, (), (), cid.endswith("vulnerable")))
                elif cid.startswith("probe-"):
                    cases.append(Case(cid, "probe", None, None, (), (),
                                      FAMILIES[cid.removeprefix("probe-")][0] == "vulnerable"))
                else:
                    lab = self.t["labels"].get(u["cve"], cid)
                    row = {"label_cve": lab.label_cve, "label_strict": lab.label_strict, "family": lab.family,
                           "base": lab.base}
                    cases.append(Case(cid, "developmental" if lab.family in DEVELOPMENTAL else "final", None, None,
                                      (), (), None, row))
            labels[u["run_id"]] = {c.case_id: case_labels(c, cases) for c in cases}
            kinds[u["run_id"]] = {c.case_id: f"{c.row['family']} on {c.row['base']}" if c.row else c.kind
                                  for c in cases}
        return replay_text(self.inputs.paths, [u["run_id"] for u in units], labels, kinds)

    @cached_property
    def replication_csvs(self) -> list[Path]:
        """The replication's Protocol A outputs, in the replication's model order (as variant_metrics was given them)."""
        rt = script("replication_table")
        self.need("protocol A")
        runs = {r["run_id"]: r for r in jsonl(self.reports / "replication" / "qlcoder_runs.jsonl")}
        paths = [p for p in (self.reports / "protocol_a").glob("*.csv") if p.stem in runs]
        return sorted(paths, key=lambda p: (runs[p.stem]["cve"], rt.MODELS.index(runs[p.stem]["model"])))

    @cached_property
    def calibration_csvs(self) -> list[Path]:
        """The calibration's Protocol A outputs, all of them (Gate B's input), in the shell's glob order."""
        self.need("calibration")
        runs = {r["run_id"] for r in jsonl(self.reports / "calibration" / "qlcoder_runs.jsonl")}
        return sorted((p for p in (self.reports / "protocol_a").glob("*.csv") if p.stem in runs), key=glob_order)

    def snapshot_labels(self, cve: str) -> dict[str, dict]:
        lab = self.t["labels"]
        return {cid: {"label_cve": x.label_cve, "label_strict": x.label_strict, "family": x.family, "base": x.base,
                      "label_status": x.status} for cid, x in lab.recorded.get(cve, {}).items()}

    def variant_body(self, csvs: Sequence[Path]) -> str:
        vm = script("variant_metrics")
        out = []
        for rule in vm.RULES:
            out += [f"### Rule: {rule}", "", *vm.score(list(csvs), rule, labels=self.snapshot_labels), ""]
        return "\n".join(out) + "\n"

    @cached_property
    def results_text(self) -> str:
        rt = script("replication_table")
        self.need("replication")
        return ("# Replication results (generated by scripts/replication_table.py)\n\n"
                + rt.tables(*rt.load(repo=self.inputs.repo, subjects=self.t["subjects"])) + "\n")

    @cached_property
    def gate_b_text(self) -> str:
        gb = script("gate_b")
        return printed(gb.main, [str(p) for p in self.calibration_csvs])

    @cached_property
    def calibration_text(self) -> str:
        self.need("calibration")
        return script("calibration_report").report(self.reports / "calibration",
                                                    script("usage_table").connect(self.inputs.paths.ledger))

    def checks_text(self, path: Path) -> str:
        rc = script("replication_checks")
        rc.DATA = self.inputs.paths.data
        return printed(rc.main, str(path))

    @cached_property
    def pilot_checks_text(self) -> str:
        self.need("pilot")
        return self.checks_text(self.reports / "memory" / "pilot_units.jsonl")

    @cached_property
    def replication_checks_text(self) -> str:
        self.need("replication")
        return self.checks_text(self.reports / "replication" / "qlcoder_runs.jsonl")

    # tables ----------------------------------------------------------------------------------------------------------
    @cached_property
    def runs(self) -> list[dict]:
        return self.t["runs"]

    def by_kind(self, stage: str, kind: str) -> list[dict]:
        return [r for r in self.runs if r["stage"] == stage and r["kind"] == kind]

    @cached_property
    def summary(self) -> dict:
        return self.t["summary"]

    @cached_property
    def split(self) -> dict[str, dict]:
        return yaml.safe_load((self.inputs.repo / "configs" / "split.yaml").read_text())["subjects"]

    @cached_property
    def s_rows(self) -> dict[str, dict]:
        return {r["cve"]: r for r in read_csv(self.reports / "condition_s.csv") if not self.inputs.skipped(r["cve"])}

    @cached_property
    def paper(self) -> list[dict]:
        return read_csv(self.inputs.repo / "upstream/qlcoder/iclr-2026-results/QLCoder.csv")

    @cached_property
    def paper_codeql(self) -> list[dict]:
        return read_csv(self.inputs.repo / "upstream/qlcoder/iclr-2026-results/CodeQL.csv")

    @cached_property
    def replication_rows(self) -> list[dict]:
        return jsonl(self.reports / "replication" / "qlcoder_runs.jsonl")

    @cached_property
    def models(self) -> dict[str, dict]:
        self.need("replication")
        return self.summary["replication"]["models"]

    @cached_property
    def views(self) -> dict:
        self.need("protocol A")
        return self.t["label_views"]

    def tokens(self, run_id: str) -> int:
        from lwt.budget import Ledger
        return Ledger(self.inputs.paths.ledger, read_only=True).run_usage(run_id)["tokens"]["total"]

    def usage_rows(self, until: str | None) -> list[dict]:
        u = script("usage_table")
        return u.rows(u.connect(self.inputs.paths.ledger), until)

    def calls(self, run_id: str) -> list[tuple[str, float, float]]:
        """(subcommand, run seconds, wait seconds) of a run's finished CodeQL calls (bin/codeql-calls.jsonl)."""
        ev = jsonl(self.inputs.paths.runs / run_id / "bin" / "codeql-calls.jsonl")
        ends = {e["pid"]: e for e in ev if e["event"] == "end"}
        return [(e["cmd"], ends[e["pid"]]["run_s"], e["wait_s"]) for e in ev if e["event"] == "start" and e["pid"] in ends]


def glob_order(p: Path) -> tuple:
    """The shell's glob order under a UTF-8 locale: punctuation ignored first, then case."""
    return re.sub(r"[^0-9a-z]", "", p.name.lower()), p.name


def printed(fn, *args) -> str:
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        fn(*args)
    return out.getvalue()


# -- the checks of hand-written reports ------------------------------------------------------------------------------

@dataclass(frozen=True)
class NotChecked:
    why: str


@dataclass
class Claim:
    """A checked statement (review S7-005): TEMPLATE is its stable wording, each {name} capturing one published value,
    so a value is bound to its category whatever it reads; VALUES gives each name its value from the artifacts (or
    NotChecked, with why)."""
    report: str
    template: str | tuple[str, ...]      # alternatives: the wording as published, then a correction's
    values: Mapping[str, Any]
    source: str

    @property
    def patterns(self) -> list[re.Pattern]:
        out = []
        for template in (self.template,) if isinstance(self.template, str) else self.template:
            parts = re.split(r"\{(\w+)\}", template)
            out.append(re.compile("".join(rf"(?P<{x}>\d[\d,]*(?:\.\d+)?)" if i % 2 else
                                          r"\s+".join(map(re.escape, x.split(" "))) for i, x in enumerate(parts))))
        return out

    def search(self, line: str) -> re.Match | None:
        return next((m for p in self.patterns if (m := p.search(line))), None)


def claims(f: Facts) -> list[Claim]:
    """Each checked statement of the hand-written reports, with its values from the artifacts. They draw on every
    group's subjects (Facts.subjects): SkippedSubject if one is skipped."""
    for group in ("pilot", "replication", "calibration", "protocol A"):
        f.need(group)
    st, rr, pa = "reports/STATUS.md", "reports/replication/README.md", "reports/replication/paper_audit.md"
    m, sm = f.models, f.summary
    s40 = sm["condition_s"]["replication_40"]
    cand = read_csv(f.reports / "subject_candidates.csv")
    split_cves = sorted(f.split)
    skipped_split = sorted(c for c in split_cves if f.inputs.skipped(c))
    s_split = [c for c in split_cves if c in f.s_rows]
    s_ids = {r["cve"] for r in read_csv(f.reports / "condition_s.csv")}
    s_accepted = [c for c in s_split if f.s_rows[c]["accepted"] == "yes"]
    manifests = sum((f.inputs.paths.data / "data" / "subjects" / "manifests" / f"{c}.json").exists() for c in split_cves)
    cal = sm["calibration"]
    plumbing = Counter()
    for key, passed in cal["plumbing_latest_valid"].items():
        plumbing[key.split(" ")[0]] += bool(passed)
    acc = cal["qlcoder_accepted_of_valid"]
    cal_runs = [r for r in jsonl(f.reports / "calibration" / "qlcoder_runs.jsonl") if r["run_id"] not in
                cal["excluded_qlcoder_runs"]]
    gate = gate_b_counts(f)
    pa_ids = defaultdict(set)
    for p in f.t["predictions"]:
        if p["evaluation"] == "protocol A" and p["case_kind"] in ("developmental", "final"):
            pa_ids[p["cve"]].add(p["case_id"])
    extraction = read_json(f.inputs.paths.runs / "x-CVE-2018-1002200-claude-sonnet-5-5-20261112-062957" /
                           "extract_summary.json") or {}
    haiku = "claude-haiku-4-5-20251001"
    budget = [r for r in f.replication_rows if r.get("error_kind") == "budget"]
    rep_flags = sum(line.startswith("CHECK") for line in f.replication_checks_text.splitlines())
    rep_waits_only = sum(wait_only(line) for line in f.replication_checks_text.splitlines())
    pilot_flags = sum(line.startswith("CHECK") for line in f.pilot_checks_text.splitlines())
    pilot_calls = sum(int(x) for x in re.findall(r"\bcalls=(\d+)", f.pilot_checks_text))
    rq = f.views["groups"]["replication"]
    agreed = rq["pooled"]["agreed"]
    min_flagged = min(x["agreed"]["fp"] for x in rq["queries"].values())
    safe_each = sorted({x["agreed"]["fp"] + x["agreed"]["tn"] for x in rq["queries"].values()})
    agreed_variants = sum(1 for cve in ("CVE-2018-1002200", "CVE-2018-1002202")
                          for x in f.t["labels"].recorded.get(cve, {}).values()
                          if x.status == "accepted" and x.label_cve == x.label_strict)
    pilot = f.by_kind("stage5-pilot", "pilot_unit")
    memory_units = [u for u in pilot if u["condition"] in ("M", "RM", "VS", "RM_RANDOM")]
    offered = [u for u in pilot if u["outcome"].startswith("offered")]
    fallback = Counter("none retrieved" if "retriev" in u["outcome"] else "none supported"
                       for u in memory_units if u["outcome"].startswith("fallback"))
    replay = replay_counts(f)
    baseline = partial_path(f)
    usage = {(r["stage"], r["model"]): r for r in f.usage_rows(None)}
    builds = jsonl(f.reports / "memory" / "builds.jsonl")
    raw37 = next(b for b in builds if b["block"] == "sol61" and b["method"] == "raw" and b["cve"] == "CVE-2023-37460"
                 and b["status"] == "rejected")
    raw_tokens = sum(f.tokens(r["run"]) for r in raw37["runs"])
    seed_tokens = f.tokens(raw37["seed"]["run"])
    standalone = {line.split("|")[1].strip(): int(line.split("|")[8]) for line in f.pilot_text.splitlines()
                  if line.startswith("| sol61-RM")}
    vs37 = next(b for b in builds if b["block"] == "sol61" and b["method"] == "VS" and b["cve"] == "CVE-2023-37460")
    quota = {q["service"]: q["used_pct"] for q in read_json(f.reports / "memory" / "quota_after_pilot.json")
             if q.get("used_pct") is not None}
    s34662 = calls_34662(f)
    folders = stopped_launches(f)
    project = yaml.safe_load((f.inputs.repo / "configs" / "project.yaml").read_text())
    limits, call_limit = project["limits"], project["execution"]["codeql_call_timeout_s"]
    rt_held = script("replication_table").HELD_BACK
    snap = snapshot_1829(f)
    paper = f.paper
    paper40 = sm["replication"]["paper"]
    se = 2 * math.sqrt(paper40["accepted"] / paper40["of"] * (1 - paper40["accepted"] / paper40["of"]) / paper40["of"])
    successes = [r for r in paper if r["Success"] == "TRUE"]
    failures = [r for r in paper if r["Success"] != "TRUE"]
    cwe22 = [r for r in paper if r["CWE ID"] == "CWE-022"]
    pre2025 = [r for r in paper if not r["CVE ID"].startswith("CVE-2025-")]
    y2025 = [r for r in paper if r["CVE ID"].startswith("CVE-2025-")]
    cq22 = [r for r in f.paper_codeql if r["CWE ID"] == "CWE-022"]
    myfaces = f.s_rows.get("CVE-2011-4367", {})
    paper_myfaces = next((r for r in f.paper_codeql if r["CVE ID"] == "CVE-2011-4367"), {})
    shared = shared_s(f, s_ids)
    s45 = m["claude-sonnet-4-5-20250929"]

    def pct(n: int, d: int) -> str:
        return f"{100 * n / d:.1f}"

    def C(report: str, template: str, source: str, **values) -> Claim:
        return Claim(report, template, values, source)
    return [
        # reports/STATUS.md
        C(st, "done: {models} models × {cves} CVEs", "reports/replication/qlcoder_runs.jsonl",
          models=len([x for x in m.values() if x]), cves=min(x["runs"] for x in m.values() if x)),
        C(st, "Sonnet 4.5 accepted on {acc} of {of} (the bar is {bar}; the paper {paper})",
          "scripts/replication_table.py; the pass rule (D-040)", acc=s45["accepted"], of=40, bar=20,
          paper=paper40["accepted"]),
        C(st, "pilot done (13 Nov 06:21–11:28, {units} units)", "reports/memory/pilot_schedule-*.json", units=len(pilot)),
        C(st, "The candidate inventory: {cands} CWE-22 CVEs across {repos} repositories", "reports/subject_candidates.csv",
          cands=len(cand), repos=len({r["repository"] for r in cand})),
        C(st, "{prepared} of the split's {split} prepared", "configs/split.yaml and which subjects have a manifest "
          "(skipped subjects: the file's existence only)", prepared=manifests, split=len(split_cves)),
        C(st, "The {paper} paper-holdout repositories are deferred ({split} and {paper2} since D-058; this line earlier "
          "said {old_split} and {old_paper})", "configs/split.yaml",
          paper=sum(s["role"] == "paper_holdout" for s in f.split.values()), split=len(split_cves),
          paper2=sum(s["role"] == "paper_holdout" for s in f.split.values()),
          old_split=NotChecked("what the line said before D-058, as the line itself records"),
          old_paper=NotChecked("what the line said before D-058, as the line itself records")),
        C(st, "accepted on {acc} of {of} subjects", "reports/condition_s.csv (skipped subjects: their CVE id only); "
          "configs/split.yaml",
          acc=NotChecked(f"of the {len(s_split)} split subjects read, {len(s_accepted)} accepted "
                         f"({', '.join(s_accepted)}); {', '.join(c for c in skipped_split if c in s_ids)} not read")
          if any(c in s_ids for c in skipped_split) else len(s_accepted),
          of=len([c for c in split_cves if c in s_ids])),
        C(st, "FALSE on all {rows} CWE-22 rows", "upstream CodeQL.csv",
          rows=len(cq22) if all(r["Success"] != "TRUE" for r in cq22) else "not all FALSE"),
        C(st, "our fix-method hits equal the paper's on all {shared} shared CVEs", "reports/condition_s.csv against "
          "upstream CodeQL.csv", shared=shared["value"]),
        C(st, "Plumbing: Sonnet, gpt-6-luna and gpt-6.1-sol {p}/{of}; Haiku {h}/{hof}", "scripts/calibration_report.py",
          p=min(plumbing[x] for x in ("claude-sonnet-5-5", "gpt-6-luna", "gpt-6.1-sol")), of=3,
          h=plumbing["claude-haiku-5-5"], hof=3),
        C(st, "every valid run was accepted, at iterations {lo}–{hi}: Haiku {ha}/{hn}, Sonnet {sa}/{sn}, gpt-6-luna "
          "{la}/{ln}, gpt-6.1-sol {oa}/{on}", "scripts/calibration_report.py",
          lo=min(r["accepted_iteration"] for r in cal_runs if r["accepted"]),
          hi=max(r["accepted_iteration"] for r in cal_runs if r["accepted"]),
          ha=acc["claude-haiku-5-5"][0], hn=acc["claude-haiku-5-5"][1], sa=acc["claude-sonnet-5-5"][0],
          sn=acc["claude-sonnet-5-5"][1], la=acc["gpt-6-luna"][0], ln=acc["gpt-6-luna"][1],
          oa=acc["gpt-6.1-sol"][0], on=acc["gpt-6.1-sol"][1]),
        C(st, "**{n} challenges** on two bases", "reports/protocol_a/*.csv (challenge rows per subject)",
          n=sum(len(v) for v in pa_ids.values())),
        C(st, "**Protocol A** on the {n} queries accepted", "scripts/gate_b.py", n=gate["valid"]),
        C(st, "a helper ({t04} of {n1}), `normalize` + `startsWith` ({t03} of {n2})", "scripts/gate_b.py",
          t04=gate["T04"], n1=gate["valid"], t03=gate["T03"], n2=gate["valid"]),
        C(st, "the reference fixes use is accepted ({t05} of {n})", "scripts/gate_b.py", t05=gate["T05_silent"],
          n=gate["valid"]),
        C(st, "Predictions are unchanged on all {n} cases", "runs/x-CVE-2018-1002200-…-062957/extract_summary.json",
          n=len(extraction.get("original") or {}) if not extraction.get("changed") else
          f"{len(extraction['changed'])} changed"),
        C(st, "every model ran all {n} CVEs", "reports/replication/qlcoder_runs.jsonl",
          n=min(x["runs"] for x in m.values() if x)),
        C(st, "The main batch is done** (D-040; {n} CVEs each)", "reports/replication/qlcoder_runs.jsonl",
          n=min(m[x]["runs"] for x in ("claude-sonnet-4-5-20250929", "claude-sonnet-5-5", "gpt-6.1-sol"))),
        C(st, "(the fidelity check): {acc} of {of}. The pass rule (at least {bar}) is met. The paper's QLCoder (Sonnet 4) "
          "succeeded on {paper} of the {of2}. Per CVE: both succeed on {both}, only the paper on {only_paper}, only ours "
          "on {only_ours}, neither on {neither}.", "scripts/replication_table.py", acc=s45["accepted"], of=40, bar=20,
          paper=paper40["accepted"], of2=paper40["of"], both=s45["both"], only_paper=s45["only_paper"],
          only_ours=s45["only_ours"], neither=s45["neither"]),
        C(st, "**Sonnet 5.5** {s55} of {of1} and **gpt-6.1-sol** {sol} of {of2}", "scripts/replication_table.py",
          s55=m["claude-sonnet-5-5"]["accepted"], of1=40, sol=m["gpt-6.1-sol"]["accepted"], of2=40),
        C(st, "**gpt-6-luna** {luna} of {of1}, **Haiku 4.5** {haiku} of {of2}", "scripts/replication_table.py",
          luna=m["gpt-6-luna"]["accepted"], of1=40, haiku=m[haiku]["accepted"], of2=40),
        C(st, "flags {flagged} of {runs} runs: the {explained} the replication README explains (D-052), and {waits} more "
          "flagged only for a CodeQL slot wait over {over} s", "scripts/replication_checks.py, rerun offline",
          flagged=rep_flags, runs=len(f.replication_rows), explained=rep_flags - rep_waits_only, waits=rep_waits_only,
          over=5),
        C(st, "ran past the wrapper's {limit} s limit on both versions with no slot wait, where the other models' calls "
          "took a median of {lo}–{hi} s. One run reached the {tok}-million token limit",
          "runs/<the five runs on CVE-2022-34662>/bin/codeql-calls.jsonl (per model and subcommand medians of query "
          "runs and analyses); configs/project.yaml", limit=s34662["limit"], lo=s34662["median_min"],
          hi=s34662["median_max"], tok=limits["run_total_tokens"] // 1_000_000),
        C(st, "passes QLCoder's test on {acc} of the {of} CVEs", "reports/condition_s.csv on the replication's 40",
          acc=len(s40["accepted"]), of=s40["of"]),
        C(st, "The {n} accepted queries on plexus-archiver and zip4j", "the replication's Protocol A outputs",
          n=len(rq["queries"])),
        C(st, "On the {n} variants whose two labels agree", "the label rows recorded in reports/protocol_a/",
          n=agreed_variants),
        C(st, "{fa} of {safe} false alarms on safe variants and {miss} of {vuln} misses on vulnerable ones, balanced "
          "accuracy {ba} (flagging everything gives {flag}; the earlier calibration queries gave {cal})",
          "the label views (scripts/variant_metrics.py's rule), agreed labels", fa=agreed["fp"],
          safe=agreed["fp"] + agreed["tn"], miss=agreed["fn"], vuln=agreed["tp"] + agreed["fn"],
          ba=f"{rq['pooled']['agreed']['balanced_accuracy']:.2f}", flag="0.50",
          cal=f"{f.views['groups']['calibration']['pooled']['agreed']['balanced_accuracy']:.2f}"),
        C(st, "every query flags at least {min} of its CVE's {safe} safe variants", "the label views, agreed labels",
          min=min_flagged, safe="/".join(map(str, safe_each))),
        C(st, "{acc} of {n} accept the no-separator check", "scripts/variant_metrics.py's rule (silent on every T05)",
          acc=no_separator(f, f.replication_csvs), n=len(rq["queries"])),
        C(st, "the only one of the {n} that the generator fits with no tool change. {v} variants, all compile",
          "data/challenges/CVE-2022-4244.public.jsonl", n=NotChecked("the variant triage's hand-written count"),
          v=len(jsonl(f.inputs.paths.data / "data" / "challenges" / "CVE-2022-4244.public.jsonl"))),
        C(st, "then the replication's {n} accepted queries on the variants", "reports/replication/qlcoder_runs.jsonl",
          n=sum(r["accepted"] for r in f.replication_rows if r["cve"] == "CVE-2022-4244")),
        C(st, "which keeps {n} CVEs", "configs/split.yaml", n=sum(s["role"] == "paper_holdout" for s in f.split.values())),
        C(st, "construction ({n} attempts; {s} M tokens on Sonnet 5.5 and {o} M on gpt-6.1-sol)",
          "the construction attempts; the ledger (stage5-build)", n=len(f.by_kind("stage5-build", "construction")),
          s=f"{usage[('stage5-build', 'claude-sonnet-5-5')]['tokens'] / 1e6:.1f}",
          o=f"{usage[('stage5-build', 'gpt-6.1-sol')]['tokens'] / 1e6:.1f}"),
        C(st, "clean; {units} units, all with terminal records", "the schedules and run_manifest.json",
          units=len(pilot) if all(u["terminal_status"] in ("completed", "error") for u in pilot) else "not all"),
        C(st, "**{n} offers**, all Sonnet 5.5 on zip4j", "the pilot units' memory events",
          n=len(offered) if {(u["block"], u["cve"]) for u in offered} == {("sonnet55", "CVE-2018-1002202")} else
          f"{len(offered)} on {sorted({u['block'] + ' ' + u['cve'] for u in offered})}"),
        C(st, "The other {n} memory units fell back: {nr} retrieved nothing, {ns} had nothing supported",
          "the pilot units' memory events", n=len(memory_units) - len(offered), nr=fallback["none retrieved"],
          ns=fallback["none supported"]),
        C(st, "(`pilot_checks.txt`: {n} need a look", "scripts/replication_checks.py on the pilot, rerun offline",
          n=pilot_flags),
        C(st, "of the {changed} changed verdicts, {own} come from the component's own clauses as the agents had edited "
          "them on the target, {builtin} from CodeQL's built-in sanitizer, {both} only from both. **As stored, the "
          "component changes {stored} of the {changed2}", "the attribution replay records (lwt.memory_run.replay_text)",
          changed=replay["changed"], own=replay["own clauses alone"], builtin=replay["built-in alone"],
          both=replay["only both together"], stored=replay["stored"], changed2=replay["changed"]),
        C(st, ("alerts on the {alerted} separator-less checks only; under `label_cve` all {fa} are false alarms",
               "alerts on the {alerted} separator-less checks only: {fa} labelled variants, all false alarms under "
               "`label_cve` and true positives under `label_strict`, and the {refs} fixed reference versions"),
          f"reports/baselines/standard_partial_path_traversal.csv ({baseline['detail']})", alerted=baseline["cases"],
          fa=baseline["accepted_fp"], refs=baseline["cases"] - baseline["accepted_fp"]),
        C(st, "({raw} + {seed} tokens): corrected totals {rm} and {rmr}", f"the ledger: {raw37['attempt']}'s runs and its "
          "seed; pilot.md's standalone totals", raw=raw_tokens, seed=seed_tokens,
          rm=standalone.get("sol61-RM-p1", 0) + raw_tokens + seed_tokens,
          rmr=standalone.get("sol61-RM_RANDOM-p1", 0) + raw_tokens + seed_tokens),
        C(st, "costing {n} more tokens", f"the ledger: the extraction run of {vs37['attempt']}",
          n=sum(f.tokens(r["run"]) for r in vs37["runs"] if r["role"] == "extraction")),
        C(st, "rebuilt all {n} Phase 3 prompts", "reports/memory/pilot_fidelity.txt (Phase 3 prompts per unit)",
          n=sum(int(x) for x in re.findall(r"phase3_prompts=(\d+)",
                                           (f.reports / "memory" / "pilot_fidelity.txt").read_text()))),
        C(st, "Slot waits: {n} wrapper calls, none waited", "scripts/replication_checks.py on the pilot", n=pilot_calls),
        C(st, "Claude Code {cc}%, Codex {cx}%", "reports/memory/quota_after_pilot.json",
          cc=f"{quota['Claude Code (Max 20x)']:.0f}", cx=f"{quota['Codex (ChatGPT Pro)']:.0f}"),
        # reports/protocol_a/replication_queries.md (its hand-written header)
        C("reports/protocol_a/replication_queries.md", "the {n} variants whose two labels agree",
          "the label rows recorded in reports/protocol_a/", n=agreed_variants),
        # reports/replication/README.md
        C(rr, "The paper's {cwe22} path-traversal (CWE-22) CVEs, minus {held} held back",
          "upstream QLCoder.csv; scripts/replication_table.py's held-back set", cwe22=len(cwe22), held=len(rt_held)),
        C(rr, "- {n} proposed course-holdout subjects", "scripts/replication_table.py's held-back set",
          n=sum(c in rt_held for c in ("CVE-2020-35460", "CVE-2022-26049", "CVE-2025-0851"))),
        C(rr, "- {n} reserved for a later paper holdout", "scripts/replication_table.py's held-back set",
          n=len(rt_held) - 3),
        C(rr, "That leaves {n}. The paper's QLCoder (Sonnet 4) succeeded on {paper} of them", "upstream QLCoder.csv",
          n=paper40["of"], paper=paper40["accepted"]),
        C(rr, "{it} iterations, {turns} turns and {hours} hour per context window, safety stops of {wall} hours and {tok} "
          "million tokens per run", "configs/project.yaml", it=limits["max_iterations"],
          turns=limits["max_turns_per_context_window"], hours=limits["context_window_timeout_s"] // 3600,
          wall=limits["run_wall_clock_s"] // 3600, tok=limits["run_total_tokens"] // 1_000_000),
        C(rr, "at least {bar} of the {of} succeed: the paper's {paper}/{of2} minus about two standard errors ({pts} points)",
          f"two standard errors of {paper40['accepted']}/{paper40['of']}", bar=math.ceil(
              paper40["accepted"] - se * paper40["of"]), of=40, paper=paper40["accepted"], of2=paper40["of"],
          pts=round(100 * se)),
        C(rr, "all five models ran all {n} CVEs", "reports/replication/qlcoder_runs.jsonl",
          n=min(x["runs"] for x in m.values() if x)),
        C(rr, "Accepted of {of}: Sonnet 4.5 {s45}, Sonnet 5.5 {s55}, gpt-6.1-sol {sol}, gpt-6-luna {luna}, Haiku 4.5 "
          "{haiku}; the paper's QLCoder (Sonnet 4) {paper}", "scripts/replication_table.py", of=40,
          s45=s45["accepted"], s55=m["claude-sonnet-5-5"]["accepted"], sol=m["gpt-6.1-sol"]["accepted"],
          luna=m["gpt-6-luna"]["accepted"], haiku=m[haiku]["accepted"], paper=paper40["accepted"]),
        C(rr, "the first launch ({first} runs, stopped", f"run folders started 18:00–18:04 without a summary or a row "
          f"({folders['times']})", first=folders["first"]),
        C(rr, "and a second ({second} Sonnet 4.5 runs", "the same run folders", second=folders["second"]),
        C(rr, "The {tok}-million-token run limit ended one run: gpt-6.1-sol on CVE-2022-34662, in its {nth}th iteration, "
          "after {n} without an acceptance", "configs/project.yaml; the one budget stop in "
          "reports/replication/qlcoder_runs.jsonl", tok=limits["run_total_tokens"] // 1_000_000,
          nth=budget[0]["iterations"] + 1 if len(budget) == 1 else f"{len(budget)} stops",
          n=budget[0]["iterations"] if len(budget) == 1 else ""),
        C(rr, "The iteration's query ran {ran} s without finishing, and the CodeQL wrapper's {limit} s per-call limit",
          "configs/project.yaml", ran=call_limit, limit=call_limit),
        C(rr, "this line said \"upstream's {up} s evaluation limit\"", "", up=NotChecked("a constant of upstream's code")),
        C(rr, "query ran {ran} s on both versions without finishing, and the CodeQL wrapper's {limit} s limit stopped it; "
          "that iteration was lost. {long} of its other calls took {lo}–{hi} s and finished",
          "runs/<Haiku 4.5's run on CVE-2022-34662>/bin/codeql-calls.jsonl", ran=s34662["limit"], limit=call_limit,
          long=s34662["haiku_long"], lo=s34662["haiku_long_min"], hi=s34662["haiku_long_max"]),
        C(rr, "took a median of {lo}–{hi} s (at most {mx} s), and the machine has {cpus} CPUs for at most {jobs} CodeQL "
          "jobs of {threads} threads", "the other four runs' codeql-calls.jsonl; configs/project.yaml",
          lo=s34662["median_min"], hi=s34662["median_max"], mx=s34662["others_max"],
          cpus=NotChecked("the machine's CPU count is in no record"),
          jobs=project["execution"]["max_codeql_concurrency"], threads=4),
        # reports/replication/paper_audit.md
        C(pa, "Adapted QLCoder in {all} valid runs, all accepted: {dev} developmental runs on our {subjects} non-holdout "
          "subjects, plus {rep} runs", f"run records as of 12 Nov 18:29 SGT ({snap['detail']})",
          all=snap["developmental"] + snap["replication"], dev=snap["developmental"], subjects=snap["subjects"],
          rep=snap["replication"]),
        C(pa, "at least {bar} of {of} CWE-22 CVEs, where the paper had {paper}. So far {rep} of its {total} runs",
          "the pass rule; upstream QLCoder.csv; run records as of 12 Nov 18:29 SGT", bar=20, of=40,
          paper=paper40["accepted"], rep=snap["replication"], total=3 * 40),
        C(pa, "reproduce exactly the headline {s}/{n} = {pct}%", "upstream QLCoder.csv", s=len(successes), n=len(paper),
          pct=pct(len(successes), len(paper))),
        C(pa, "{short} of the {fail} failures report fewer than {it} iterations", "upstream QLCoder.csv",
          short=sum(int(r["Iteration Count"] or 0) < 10 for r in failures), fail=len(failures), it=10),
        C(pa, "- {s}/{n} = {pct}% succeed and {c}/{n2} compile", "upstream QLCoder.csv", s=len(successes), n=len(paper),
          pct=pct(len(successes), len(paper)), c=sum(r["Compilation Success"] == "TRUE" for r in paper), n2=len(paper)),
        C(pa, "- CWE-22: {s}/{n} = {pct}%. Pre-2025: {pre}%. 2025: {y}%", "upstream QLCoder.csv",
          s=sum(r["Success"] == "TRUE" for r in cwe22), n=len(cwe22),
          pct=pct(sum(r["Success"] == "TRUE" for r in cwe22), len(cwe22)),
          pre=pct(sum(r["Success"] == "TRUE" for r in pre2025), len(pre2025)),
          y=pct(sum(r["Success"] == "TRUE" for r in y2025), len(y2025))),
        C(pa, "follows this rule on {a} of {b} rows. {f} of its {s} successes still raise alerts on the fixed version",
          "upstream QLCoder.csv", a=sum(follows_rule(r) for r in paper), b=len(paper),
          f=sum(int(r["fixed_num_results"] or 0) > 0 for r in successes), s=len(successes)),
        C(pa, "the paper does not define: {t} TRUE in {n} rows, and FALSE on all {n22} CWE-22 rows",
          "upstream CodeQL.csv", t=sum(r["Success"] == "TRUE" for r in f.paper_codeql), n=len(f.paper_codeql),
          n22=len(cq22) if all(r["Success"] != "TRUE" for r in cq22) else "not all FALSE"),
        C(pa, "on myfaces (CVE-2011-4367) we find {ours} alerts and the paper {theirs}",
          "reports/condition_s.csv, upstream CodeQL.csv", ours=myfaces.get("vuln_alerts", ""),
          theirs=paper_myfaces.get("vuln_num_results", "")),
    ]


def check_subject_table(f: Facts, report: str, text: str) -> tuple[list[Row], set[int]]:
    """The paper audit's §3 table, cell by cell (review S7-005), for the subjects not skipped: the paper's CodeQL
    (fix-method alerts / all alerts), ours (vulnerable → fixed), the paper's QLCoder iteration, and our runs' accepted
    iterations by model (W: the whole diff, calibration and pre-protocol; C: the CVE diff, the replication). Returns
    the rows and the lines they cover."""
    paper = {r["CVE ID"]: r for r in f.paper}
    cq = {}
    for r in f.paper_codeql:
        cq.setdefault(r["CVE ID"], r)
    names = {"Sonnet 5.5": "claude-sonnet-5-5", "Haiku 5.5": "claude-haiku-5-5", "gpt-6-luna": "gpt-6-luna",
             "gpt-6.1-sol": "gpt-6.1-sol", "Sonnet 4.5": "claude-sonnet-4-5-20250929"}
    excluded = set(f.summary["calibration"]["excluded_qlcoder_runs"])
    whole = [r for r in jsonl(f.reports / "calibration" / "qlcoder_runs.jsonl") + jsonl(
        f.reports / "replication" / "pre_protocol_runs.jsonl") if r["run_id"] not in excluded and r["accepted"]
        and not r.get("max_iteration")]
    cve_diff = [r for r in f.replication_rows if r["accepted"]]
    rows, covered = [], set()
    source = "upstream CodeQL.csv and QLCoder.csv; reports/condition_s.csv; calibration, pre-protocol, replication runs"
    for i, line in enumerate(text.splitlines()):
        m = re.match(r"\| (CVE-\d+-\d+) \(", line)
        if not m or "Proposed split" in line:
            continue
        covered.add(i)
        cve, cells = m.group(1), [c.strip() for c in line.strip().strip("|").split("|")]
        if f.inputs.skipped(cve):
            rows.append(Row(report, i + 1, clip(line), ", ".join(quantities(line)), "", "", "not checked",
                            "a skipped subject (its data is not read)"))
            continue
        s = f.s_rows.get(cve, {})
        fields = {2: [cq[cve]["vuln_tp_results_method"], cq[cve]["vuln_num_results"]] if cve in cq else [],
                  3: [s.get("vuln_in_target"), s.get("vuln_alerts"), s.get("fixed_in_target"), s.get("fixed_alerts")],
                  4: [paper[cve]["Iteration Count"]] if cve in paper else []}
        expected5 = []
        for part, runs in (("W:", whole), ("C:", cve_diff)):
            seg = cells[5].split(part, 1)[1].split("C:", 1)[0] if part in cells[5] else ""
            for name, _ in re.findall(r"(Sonnet 5\.5|Haiku 5\.5|gpt-6-luna|gpt-6\.1-sol|Sonnet 4\.5) @(\d+)", seg):
                r = next((r for r in runs if r["cve"] == cve and r["model"] == names[name]), None)
                expected5.append(r["accepted_iteration"] if r else "no such accepted run")
        fields[5] = expected5
        for k, want in fields.items():
            published = quantities(cells[k])
            got = [norm(int(x)) if str(x).isdigit() else norm(x) for x in want]
            if published or got:
                rows.append(Row(report, i + 1, clip(f"{cells[0]} | {cells[k]}"), ", ".join(published), ", ".join(got),
                                source, "match" if published == got else "MISMATCH"))
    return rows, covered


def snapshot_1829(f: Facts) -> dict:
    """The paper audit's snapshot (12 Nov 18:29 SGT): replication runs that had ended by then (start time from the run
    id, plus wall time), and the valid developmental runs on whole diffs (calibration, the adapter smoke run left out,
    and the pre-protocol runs)."""
    from datetime import datetime, timedelta
    at = datetime(2026, 11, 12, 18, 29)

    def ended(r: Mapping) -> bool:
        start = datetime.strptime(r["run_id"][-15:], "%Y%m%d-%H%M%S")
        return r.get("wall_s") is not None and start + timedelta(seconds=r["wall_s"]) <= at
    rep = [r for r in f.replication_rows if ended(r)]
    excluded = set(f.summary["calibration"]["excluded_qlcoder_runs"])
    cal = [r for r in jsonl(f.reports / "calibration" / "qlcoder_runs.jsonl")
           if r["run_id"] not in excluded and not r.get("max_iteration")]
    pre = [r for r in jsonl(f.reports / "replication" / "pre_protocol_runs.jsonl") if r["accepted"]]
    dev = cal + pre
    return {"replication": len(rep), "developmental": len(dev), "subjects": len({r["cve"] for r in dev}),
            "detail": f"{len(rep)} replication runs ended; {len(cal)} calibration + {len(pre)} pre-protocol runs on "
                      f"{len({r['cve'] for r in dev})} subjects"}


def wait_only(line: str) -> bool:
    """A replication_checks.py line flagged only for a CodeQL slot wait over 5 s."""
    fields = dict(re.findall(r"(\w[\w>]*)=(\S+)", line))
    return (line.startswith("CHECK") and int(fields.get("waited>5s", 0)) > 0 and "error" not in fields
            and "terminal" not in fields and " no " not in line and all(
                fields.get(k, "0") == "0" for k in ("near_limit", "killed", "lost_otherwise", "log_timeouts")))


def follows_rule(r: Mapping) -> bool:
    ok = int(r["vuln_tp_results_method"] or 0) > 0 and int(r["fixed_tp_results_method"] or 0) == 0
    return ok == (r["Success"] == "TRUE")


def gate_b_counts(f: Facts) -> dict:
    """Gate B's numbers that STATUS.md quotes, by scripts/gate_b.py's own functions on its inputs."""
    gb = script("gate_b")
    excluded = script("calibration_report").excluded_runs(f.reports / "calibration")
    loaded = [(p, *gb.load(p)) for p in f.calibration_csvs if p.stem not in excluded]
    good = [ch for _, refs, ch in loaded if gb.valid(gb.reference(refs, "positive"))]

    def flagged(family: str, base: str, verdict: str) -> int:
        return sum(gb.verdict(r) == verdict for ch in good for r in ch if (r["family"], r["base"]) == (family, base))

    return {"valid": len(good), "T04": flagged("T04", "fixed", "flagged"), "T03": flagged("T03", "fixed", "flagged"),
            "T05_silent": flagged("T05", "fixed", "silent")}


def no_separator(f: Facts, csvs: Sequence[Path]) -> int:
    """Queries silent on every T05 variant (scripts/variant_metrics.py's "accepts the no-separator check")."""
    n = 0
    for p in csvs:
        rows = read_csv(p)
        n += all(r["positive"] == "False" for r in rows if r["family"] == "T05")
    return n


def replay_counts(f: Facts) -> dict:
    text = f.replay_text
    m = re.search(r"Changed verdicts: (\d+)\. Reproduced by: (.*?)\. The component as stored changes (\d+)", text)
    out = Counter({"changed": int(m.group(1)), "stored": int(m.group(3))}) if m else Counter()
    for n, why in re.findall(r"(\d+) ([a-z -]+?)(?:,|$)", m.group(2) if m else ""):
        out[why.strip()] = int(n)
    return out


def partial_path(f: Facts) -> dict:
    """The standard partial-path queries' alerts (review S7-008): coverage (the cases either query alerts on) apart
    from correctness (the alerted cases whose labels are accepted and safe under label_cve: false positives), and the
    alerted cases whose labels are not accepted variant labels (the fixed reference versions)."""
    rows = read_csv(f.reports / "baselines" / "standard_partial_path_traversal.csv")
    hit = {(r["cve"], r["case_id"]): r for r in rows if r["positive"] == "True"}
    labels = f.t["labels"]
    status = {k: labels.get(*k).status for k in hit}
    accepted_fp = [k for k in hit if status[k] == "accepted" and labels.get(*k).label_cve == "target_negative"]
    other = Counter(status[k] for k in hit if status[k] != "accepted")
    return {"cases": len(hit), "accepted_fp": len(accepted_fp),
            "detail": f"{len(hit)} cases alerted; {len(accepted_fp)} of them accepted-label variants that are safe under "
                      "label_cve (false positives) and " + ", ".join(f"{n} with status {st}" for st, n in sorted(
                          other.items())) + " (the subjects' fixed reference versions)"}


def calls_34662(f: Facts) -> dict:
    medians, others_max, haiku = [], 0.0, []
    for r in (r for r in f.replication_rows if r["cve"] == "CVE-2022-34662"):
        calls = [(c, s) for c, s, _ in f.calls(r["run_id"]) if c in ("query run", "database analyze")]
        if r["model"].startswith("claude-haiku-4-5"):
            haiku = [s for _, s in calls]
            continue
        for sub in ("query run", "database analyze"):
            xs = [s for c, s in calls if c == sub]
            if xs:
                medians.append(statistics.median(xs))
        others_max = max([others_max, *(s for _, s in calls)])
    long = [s for s in haiku if 250 <= s < 1799]
    return {"median_min": round(min(medians)), "median_max": round(max(medians)), "others_max": round(others_max),
            "haiku_long": len(long), "haiku_long_min": math.floor(min(long)) if long else "",
            "haiku_long_max": math.ceil(max(long)) if long else "",
            "limit": round(max(haiku)) if haiku else ""}


def stopped_launches(f: Facts) -> dict:
    """Replication run folders started 18:00–18:04 on 12 Nov that have neither a run summary nor a run record."""
    recorded = {r["run_id"] for name in ("qlcoder_runs.jsonl", "pre_protocol_runs.jsonl")
                for r in jsonl(f.reports / "replication" / name)}
    found = sorted(p for p in f.inputs.paths.runs.glob("q-CVE-*-20261112-180[0-4]*")
                   if p.is_dir() and p.name not in recorded and not (p / "run_summary.json").exists()
                   and not f.inputs.skipped(re.search(r"CVE-\d+-\d+", p.name).group(0)))
    times = Counter(p.name[-6:] for p in found)
    return {"total": len(found), "first": sum(n for t, n in times.items() if t < "180400"),
            "second": sum(n for t, n in times.items() if t >= "180400"),
            "times": ", ".join(f"{t[:2]}:{t[2:4]}:{t[4:]} ×{n}" for t, n in sorted(times.items()))}


def shared_s(f: Facts, s_ids: set[str]) -> dict:
    """Condition S's fix-method hits on the vulnerable versions against the paper's CodeQL.csv on the split's subjects
    both have (the first CodeQL.csv row per CVE). A claim over all of them is unchecked when a skipped subject is among
    them (review S7-007): only the subjects read are compared."""
    paper = {}
    for r in f.paper_codeql:
        paper.setdefault(r["CVE ID"], r)
    both = sorted(c for c in paper if c in f.split and c in s_ids)
    read = [c for c in both if c in f.s_rows]
    equal = [c for c in read if int(f.s_rows[c]["vuln_in_target"]) == int(paper[c]["vuln_tp_results_method"] or 0)]
    skipped = [c for c in both if f.inputs.skipped(c)]
    detail = f"{len(equal)} of {len(read)} compared are equal" + (f", {len(skipped)} skipped ({', '.join(skipped)})"
                                                                  if skipped else "")
    if len(equal) < len(read):
        return {"value": f"{len(equal)} of {len(read)} equal", "detail": detail}
    return {"value": NotChecked(detail) if skipped else len(both), "detail": detail}


# -- unchecked numbers: their reasons, by section --------------------------------------------------------------------

UNCHECKED = {
    "reports/STATUS.md": [
        ("## Stage 0", "configuration and setup (versions, pins, file sizes), not a recorded result"),
        ("## Stage 1", "harness design and a probe's observations, not a tabulated result"),
        ("Buildless Gradle builds wrote", "disk sizes measured at the time, not recorded in an artifact"),
        ("Variant-test triage", "the variant triage's hand-written count (reports/variant_triage/), not a run record"),
        ("the only one of the 17", "the variant triage's hand-written count (reports/variant_triage/), not a run record"),
        ("reviewers agreed with all 20 labels", "a review's finding, not an experiment record"),
        ("offline tests pass", "a test run's count at the time, not an experiment record"),
        ("Round 1 failed with", "review rounds (reports/reviews/), not experiment records"),
        ("504 CodeQL calls", "a count over a time window of the call logs (D-060), not recomputed here"),
        ("undeclared 900 s limit", "a code default (D-062), not a recorded result"),
        ("A wait over 5 s now fails", "a checker setting"),
        ("user id 0", "a code detail of the refactoring (D-053)"),
        ("| Stage | State | Gate |", "review rounds and gate states (reports/reviews/), not experiment records"),
        ("## Decisions needed", "decisions and label checks (private_evaluation/ is not read: the instruction)"),
        ("## Next", "plans and dates"),
        ("", "not covered by a check"),
    ],
    "reports/replication/README.md": [("", "not covered by a check (protocol text, times or a quoted setting)")],
    "reports/replication/paper_audit.md": [
        ("## 2. What the paper reports", "the paper's text or tables as quoted (arXiv), not one of our records"),
        ("## 3. Our 10 subjects", "the 12 Nov 18:29 snapshot of runs, or held-out subjects' values (skipped)"),
        ("## 4. How our adapted QLCoder deviates", "setup and configuration"),
        ("## 5. The standard-CodeQL discrepancy", "the 12 Nov audit's observations (held-out subjects' sources and "
                                                   "alerts are not read)"),
        ("**Commands**", "commands"),
        ("", "not covered by a check (the 12 Nov 18:29 draft's snapshot, the paper's text, or held-out data)"),
    ],
    "reports/protocol_a/README.md": [("", "not covered by a check")],
    "reports/protocol_a/replication_queries.md": [("", "the hand-written header")],
}


def logical_lines(text: str) -> list[tuple[int, str]]:
    """TEXT's lines with hard-wrapped continuations joined: (index of the first physical line, the joined line). A
    line starts anew at a heading, a table row, a list item, a code fence or after a blank line."""
    out: list[tuple[int, str]] = []
    fence = False
    for i, line in enumerate(text.splitlines()):
        stripped = line.strip()
        fence ^= stripped.startswith("```")
        new = (not out or fence or not stripped or stripped.startswith(("#", "|", "- ", "* ", "```", "<!--"))
               or re.match(r"\d+\. ", stripped) or not out[-1][1].strip() or out[-1][1].lstrip().startswith(("|", "#")))
        if new:
            out.append((i, line))
        else:
            out[-1] = (out[-1][0], out[-1][1].rstrip() + " " + stripped)
    return out


def check_handwritten(report: str, text: str, cs: Sequence[Claim], omit: set[int] = frozenset(),
                      why: str | None = None) -> list[Row]:
    """REPORT's numbers, logical line by logical line. A claim's template (review S7-005) finds its line by its
    wording and binds each captured value to its category, which is compared with the value from the artifacts; the
    line's other numbers are listed as not checked, with their section's reason (WHY instead, when given). A claim
    whose wording is not in the report is a mismatch. Lines starting at an index in OMIT are checked elsewhere."""
    logical = logical_lines(text)
    found: dict[int, list[tuple[Claim, re.Match]]] = defaultdict(list)
    missing = []
    for c in cs:
        if c.report != report:
            continue
        hit = next(((i, m) for i, (_, line) in enumerate(logical) if (m := c.search(line))), None)
        if hit is None:
            missing.append(c)
        else:
            found[hit[0]].append((c, hit[1]))
    rows = []
    section = ""
    for i, (start, line) in enumerate(logical):
        n = start + 1
        if line.startswith("#"):
            section = ""
        for marker, _ in UNCHECKED.get(report, []):
            if marker and marker.startswith(("##", "**", "|")) and line.startswith(marker):
                section = marker
        if start in omit:
            continue
        spans = []
        for c, m in found.get(i, []):
            for name, value in c.values.items():
                if name not in m.groupdict():      # a group of the other wording
                    continue
                published = m.group(name).replace(",", "")
                spans.append(m.span(name))
                if isinstance(value, NotChecked):
                    rows.append(Row(report, n, clip(line), published, "", c.source, "not checked", value.why))
                else:
                    got = norm(value)
                    rows.append(Row(report, n, clip(line), published, got, c.source,
                                    "match" if got == published else "MISMATCH", f"as {name}"))
        rest = list(line)
        for a, b in spans:
            rest[a:b] = " " * (b - a)
        remaining = quantities("".join(rest))
        if remaining:
            reason = why \
                or next((w for marker, w in UNCHECKED.get(report, []) if marker and marker in line), None) \
                or next((w for marker, w in UNCHECKED.get(report, []) if marker == section), None) \
                or next((w for marker, w in UNCHECKED.get(report, []) if not marker), "not covered by a check")
            rows.append(Row(report, n, clip(line), ", ".join(remaining), "", "", "not checked", reason))
    for c in missing:
        rows.append(Row(report, 0, clip(str(c.template)), ", ".join(c.values), "", c.source, "MISMATCH",
                        "the claim's wording is not in the report"))
    return rows


# -- the report ------------------------------------------------------------------------------------------------------

def parity(inputs: Inputs, t: Mapping[str, Any]) -> str:
    f = Facts(inputs, t)
    repo = inputs.repo
    read = {name: (repo / name).read_text() for name in PUBLISHED}
    rows: list[Row] = []
    pilot = read["reports/memory/pilot.md"]
    labelling = section_lines(pilot, "## Labelling effort (shared)")
    rows += compare_regenerated("reports/memory/pilot.md", pilot, lambda: f.pilot_text,
                                "lwt.memory_run.pilot_report (schedules, pilot_units.jsonl, run records, the store, "
                                "the ledger)",
                                lambda i, line: "the labelling section reads private_evaluation/ (not opened: the "
                                "instruction)" if i in labelling else None)
    rows += compare_regenerated("reports/memory/attribution_replay.md", read["reports/memory/attribution_replay.md"],
                                lambda: f.replay_text, "lwt.memory_run.replay_text (runs/<unit>/memory/"
                                "attribution_replay-r2.json; labels recorded in reports/protocol_a/)")
    rq = read["reports/protocol_a/replication_queries.md"]
    head = rq.split("### Rule:", 1)[0]
    try:
        cs, why = claims(f), None
    except SkippedSubject as e:
        cs, why = [], f"the checks need a skipped subject ({e})"
    rows += check_handwritten("reports/protocol_a/replication_queries.md", head, cs, why=why)
    rows += compare_regenerated("reports/protocol_a/replication_queries.md", rq,
                                lambda: head + f.variant_body(f.replication_csvs),
                                "scripts/variant_metrics.py on the replication's Protocol A outputs (labels recorded "
                                "in them)", lambda i, line: "" if i < head.count("\n") else None)
    rows += compare_regenerated("reports/replication/results.md", read["reports/replication/results.md"],
                                lambda: f.results_text, "scripts/replication_table.py (reports/replication/"
                                "qlcoder_runs.jsonl, upstream QLCoder.csv)")
    usage_lines = {i for i, line in enumerate(read["reports/STATUS.md"].splitlines())
                   if line.startswith("| ") and line.endswith("| subscription |")}
    table_rows, table_lines = check_subject_table(f, "reports/replication/paper_audit.md",
                                                  read["reports/replication/paper_audit.md"])
    rows += table_rows
    for name in ("reports/STATUS.md", "reports/protocol_a/README.md", "reports/replication/README.md",
                 "reports/replication/paper_audit.md"):
        omit = usage_lines if name == "reports/STATUS.md" else table_lines if name.endswith("paper_audit.md") else set()
        rows += check_handwritten(name, read[name], cs, omit, why)
    rows += usage_rows(f, read["reports/STATUS.md"])
    supporting = supporting_rows(f) + replay_rows(f) + manifest_rows(f)
    return render(rows, supporting, inputs, f)


def subjects_rows(f: Facts) -> list[Row]:
    """The regenerated inventory against reports/subjects.csv as published (review S7-004); unchecked when there is
    none; a skipped subject's published row is listed as not checked."""
    rows = []
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=script("prepare_subject").SUBJECT_COLUMNS, lineterminator="\n")
    writer.writeheader()
    writer.writerows(f.t["subjects"])
    if not (f.reports / "subjects.csv").exists():          # nothing published to compare with (review S7-004)
        return [Row("reports/subjects.csv", 0, "(no published file)", "", "", "", "not checked",
                    "no reports/subjects.csv to compare the regenerated inventory with")]
    published = (f.reports / "subjects.csv").read_text()
    rows += compare_text("reports/subjects.csv", published, buf.getvalue(),
                         "scripts/prepare_subject.py's rows from the subject manifests (read, not refreshed)",
                         lambda i, line: "a skipped subject (its manifest is not read)"
                         if f.inputs.skipped(line.split(",", 1)[0]) else None, quantities=csv_numbers)
    return rows


def replay_rows(f: Facts) -> list[Row]:
    """The Stage 6 tables replayed from the exported selection alone (stage6_selection.json, as written; review
    S7-014): the selected predictions, each target's accepted-only decision, and the label views' provisional twin
    agreement and one-edit pair counts must equal this run's."""
    from lwt.evaluate import stage6_replay
    if not f.t["stage6"]["export"]:
        return []
    export = json.loads(f.t["selection_json"])                                            # the file, as written
    views = f.t["label_views"]["groups"]["replication"]      # regenerated on both sides: no published value, no skip
    cohort = list(views["queries"])                          # the label views' Protocol A cohort (the replication's)
    anchors = [p for p in f.t["predictions"] if p["evaluation"] == "protocol A" and p["run_id"] in cohort]
    replay = stage6_replay(export, anchors, cohort)
    name, source = "reports/stage6_selection.json", "lwt.evaluate.stage6_replay on the exported selection alone"
    rows = []

    def compare(what: str, published, regenerated) -> None:
        a, b = norm(published), norm(regenerated)
        rows.append(Row(name, 0, what, a, b, source, "match" if a == b else "MISMATCH"))

    compare("selected Stage 6 predictions (predictions.csv rows)",
            sum(p["run_id"].startswith("stage6/") for p in f.t["predictions"]), replay["predictions"])
    pooled = views["pooled"]
    for view in VIEWS:
        compare(f"one-edit pairs complete / scored, {view} (label views)",
                f"{pooled['pairs'][view]['complete']} of {pooled['pairs'][view]['pairs']}",
                f"{replay['pairs'][view]['complete']} of {replay['pairs'][view]['pairs']}")
    compare("twins alerted / evaluated (label views)",
            f"{pooled['twins']['alerted']} of {pooled['twins']['evaluated']}",
            f"{replay['twins']['alerted']} of {replay['twins']['evaluated']}")
    for e in f.t["stage6"]["targets"]:
        key = f"{e['folder']}/{e['target']}"
        same = json.dumps(e["accepted_only"], sort_keys=True) == json.dumps(replay["decisions"].get(key), sort_keys=True)
        rows.append(Row(name, 0, f"accepted-only decision of {key}", "as made", "same" if same else "differs", source,
                        "match" if same else "MISMATCH"))
    return rows


def module_files() -> set[Path]:
    """The files of the Python modules imported (source, bytecode, extension): code, not inputs. A file run as a
    script (runpy, as the evaluator's registry specifications are) is not among them (review S7-014)."""
    return {Path(p).resolve() for m in list(sys.modules.values()) for p in (getattr(m, "__file__", None),
                                                                              getattr(m, "__cached__", None)) if p}


def manifest_gaps(opened: set[Path], declared: set[Path], trees: Sequence[Path], roots: Sequence[Path],
                  ignored: Sequence[Path] = ()) -> tuple[list[Path], list[Path]]:
    """(files opened under ROOTS that the manifest does not list, by digest or in one of TREES; files it lists that
    were not opened, wherever they are). Opened files under IGNORED (the scorer's generated label folder, the Python
    installation) and imported modules' files are not inputs (review S7-020)."""
    modules = module_files()
    inputs = {p for p in opened if p not in modules and "__pycache__" not in p.parts      # bytecode caches: code
              and not any(p.is_relative_to(d) for d in ignored)}
    undeclared = sorted(p for p in inputs - declared if any(p.is_relative_to(r) for r in roots)
                        and not any(p.is_relative_to(d) for d in trees))
    return undeclared, sorted(declared - opened)


def manifest_rows(f: Facts) -> list[Row]:
    """summary.json's manifest against what the tables open (reviews S7-012, S7-014, S7-020): the tables made again
    while Python's audit hook records the files opened (lwt.evaluate.opened_by). Every file opened under the data
    root, the repository and the input folders given (--stage6, --labels) must be listed (by its digest, or in a listed
    tree), and every listed file opened, wherever it is (`manifest_gaps`); the ledger, a database, is declared by its
    state."""
    from lwt.evaluate import input_files, opened_by, tables
    again, opened = opened_by(tables, f.inputs)
    roots = [Path(r).resolve() for r in (f.inputs.paths.data, f.inputs.repo, *f.inputs.stage6,
                                         *([f.inputs.labels] if f.inputs.labels else []))]
    ignored = [Path(p).resolve() for p in (*again["stage6"]["inputs"]["generated"], sys.prefix, sys.base_prefix)]
    undeclared, unread = manifest_gaps(opened, {p.resolve() for p in input_files(f.inputs, again)},
                                       [Path(d).resolve() for d in again["stage6"]["inputs"]["trees"]], roots, ignored)
    name, source = "summary.json (provenance)", "lwt.evaluate.opened_by(tables): the files a second reading opened"

    def shown(paths: Sequence[Path]) -> str:
        return "; ".join(str(p).replace(str(roots[0]), "$LWT_DATA_ROOT") for p in paths[:5]) + (
            f"; and {len(paths) - 5} more" if len(paths) > 5 else "")
    same = again["provenance"]["inputs"]["sha256"] == f.t["provenance"]["inputs"]["sha256"]
    return [Row(name, 0, "the second reading's manifest is the published one (input digest)", "same",
                "same" if same else "differs (an input changed between the readings)", source,
                "match" if same else "MISMATCH"),
            Row(name, 0, "files opened that the manifest does not list", "0", str(len(undeclared)), source,
                "match" if not undeclared else "MISMATCH", shown(undeclared)),
            Row(name, 0, "files the manifest lists that were not opened", "0", str(len(unread)), source,
                "match" if not unread else "MISMATCH", shown(unread))]


def section_lines(text: str, heading: str) -> set[int]:
    lines, out, inside = text.splitlines(), set(), False
    for i, line in enumerate(lines):
        if line.startswith("## "):
            inside = line.startswith(heading)
        if inside:
            out.add(i)
    return out


def usage_rows(f: Facts, status: str) -> list[Row]:
    """STATUS.md's usage table against the ledger as of the time its heading gives (review S7-006; Asia/Singapore, the
    minute as written), keyed by stage, CLI, model and channel, in both directions: a published row the ledger
    does not give, or gives otherwise, and a ledger row the table lacks, are mismatches. On a mismatch, the span of
    ledger times at which the whole table holds is given."""
    from datetime import datetime, timedelta
    lines = status.splitlines()
    head = next(i for i, line in enumerate(lines) if line.startswith("## Recorded model calls"))
    year = re.search(r"As of (\d{4})-", status)
    day, month, hour, minute = re.search(r"from the ledger, (\d{1,2}) (\w{3}) (\d{1,2}):(\d{2})", lines[head]).groups()
    stated = datetime.strptime(f"{year.group(1) if year else 2026} {month} {day} {hour}:{minute}", "%Y %b %d %H:%M")
    cutoff = (stated - timedelta(hours=8)).isoformat(timespec="milliseconds")
    start = next(i for i in range(head, len(lines)) if lines[i].startswith("| Stage | CLI | Model"))
    table = [(i, line) for i, line in enumerate(lines[start + 2:], start + 2) if line.startswith("|")]
    at = {(r["stage"], r["cli"], r["model"], r["channel"]): r for r in f.usage_rows(cutoff)}
    source = f"scripts/usage_table.py on the ledger as of {day} {month} {hour}:{minute} SGT (the heading's time)"
    rows, seen = [], set()
    for i, line in table:
        cells = [c.strip() for c in line.strip("|").split("|")]
        key = (cells[0], cells[1], cells[2], cells[7])
        seen.add(key)
        r = at.get(key)
        pub = [cells[3], cells[4], cells[5], cells[6].replace(",", "")]
        got = [str(r["calls"]), str(r["settled"]), str(r["unresolved"]), str(r["tokens"])] if r else ["(no row)"] * 4
        for status_word, same in (("match", True), ("MISMATCH", False)):
            pairs = [(a, b) for a, b in zip(pub, got) if (a == b) == same]
            if pairs:
                rows.append(Row("reports/STATUS.md", i + 1, clip(line), ", ".join(a for a, _ in pairs),
                                ", ".join(b for _, b in pairs), source, status_word, ""))
    for key, r in at.items():
        if key not in seen:
            rows.append(Row("reports/STATUS.md", head + 1, " | ".join(key), "(no published row)",
                            f"{r['calls']}, {r['settled']}, {r['unresolved']}, {r['tokens']}", source, "MISMATCH",
                            "a ledger row the table lacks"))
    if any(r.status == "MISMATCH" for r in rows):
        window = usage_window(f, [line for _, line in table])
        for r in rows:
            if r.status == "MISMATCH":
                r.note = f"the ledger gives the whole table exactly as of {window}"
    return rows


def usage_window(f: Facts, table: Sequence[str]) -> str:
    """The span of ledger times at which scripts/usage_table.py gives TABLE exactly."""
    db = script("usage_table").connect(f.inputs.paths.ledger)
    times = sorted({t for (t,) in db.execute("SELECT started_at FROM invocations")} |
                   {t for (t,) in db.execute("SELECT ended_at FROM invocations WHERE ended_at IS NOT NULL")})
    want = [[c.strip() for c in line.strip("|").split("|")] for line in table]
    script_md = script("usage_table").markdown

    def same(at: str) -> bool:
        got = [[c.strip() for c in line.strip("|").split("|")] for line in script_md(f.usage_rows(at))[2:]]
        return got == want
    ok = [t for t in times if same(t)]
    if not ok:
        return "no time"
    last = ok[-1]
    after = next((t for t in times if t > last), None)
    return f"{to_sgt(ok[0])} to {to_sgt(after) if after else 'now'} (SGT; {ok[0]} to {after} UTC)"


def to_sgt(iso: str) -> str:
    from datetime import datetime, timedelta
    d = datetime.fromisoformat(iso.replace("Z", "+00:00")) + timedelta(hours=8)
    return d.strftime("%d %b %H:%M:%S")


def supporting_rows(f: Facts) -> list[Row]:
    """Regenerations behind STATUS.md's numbers, compared with their own published files."""
    rows = []
    rows += compare_regenerated("reports/gate_B.md", (f.reports / "gate_B.md").read_text(), lambda: f.gate_b_text,
                                "scripts/gate_b.py on the calibration's Protocol A outputs")
    rows += compare_regenerated("reports/calibration/summary.md",
                                (f.reports / "calibration" / "summary.md").read_text(), lambda: f.calibration_text,
                                "scripts/calibration_report.py (calibration logs, the ledger)")
    rows += compare_regenerated("reports/memory/pilot_checks.txt",
                                (f.reports / "memory" / "pilot_checks.txt").read_text(), lambda: f.pilot_checks_text,
                                "scripts/replication_checks.py on reports/memory/pilot_units.jsonl")
    return rows + subjects_rows(f)


def render(rows: Sequence[Row], supporting: Sequence[Row], inputs: Inputs, f: Facts) -> str:
    def counts(rs, report=None):
        c = Counter(r.status for r in rs if report is None or r.report == report)
        n = Counter()
        for r in rs:
            if report is None or r.report == report:
                n[r.status] += len([x for x in r.published.split(", ") if x])
        return c, n

    out = ["# Evaluator parity with the published numbers (generated)", "",
           "Generated by `python -m lwt.evaluate --parity` (src/lwt/evaluate_parity.py) from the recorded artifacts; "
           "no model call and no CodeQL run. Each number published in reports/STATUS.md, reports/memory/pilot.md, "
           "reports/memory/attribution_replay.md, reports/protocol_a/ and reports/replication/ is listed with the "
           "value regenerated from the artifacts and its source, mismatches first. Nothing was adjusted to match.", "",
           "How. Generated reports are generated again by their own generators and compared line by line, number by "
           "number. In hand-written reports, numbers are found per line after identifiers, dates, times, versions "
           "and code spans are taken out (a heuristic: a few identifiers may still be listed as numbers); a check "
           "gives a number its value from the artifacts, and a number no check covers is listed as not checked, "
           "with the reason of its section. Rows list a line's numbers together when they share a status.", "",
           "Scope of this run: " + (f"subjects skipped (nothing of them read): {', '.join(sorted(inputs.skip))}; "
                                    if inputs.skip else "no subject skipped; ")
           + ("labels from " + str(inputs.labels) if inputs.labels else
              "labels from construction and from the label rows recorded in reports/protocol_a/ and reports/r/ "
              "(private_evaluation/ not read)") + ".", ""]
    total, ntotal = counts(rows)
    out += ["## Summary", "", "Lines: distinct report lines with a checked or listed number (review S7-013); a line can "
            "hold numbers of several statuses.", "",
            "| Report | Lines | Numbers matching | Numbers mismatching | Numbers not checked |", "|---|---|---|---|---|"]
    for name in PUBLISHED:
        c, n = counts(rows, name)
        lines = len({(r.report, r.line) for r in rows if r.report == name})
        out.append(f"| {name} | {lines} | {n['match']} | {n['MISMATCH']} | {n['not checked']} |")
    out.append(f"| All | {len({(r.report, r.line) for r in rows})} | {ntotal['match']} | {ntotal['MISMATCH']} | "
               f"{ntotal['not checked']} |")
    sc, sn = counts(supporting)
    out += ["", f"Supporting regenerations (sources of STATUS.md's numbers; not in the requested list): "
                f"{sn['match']} numbers match, {sn['MISMATCH']} mismatch, {sn['not checked']} not checked.", ""]
    mism = [r for r in [*rows, *supporting] if r.status == "MISMATCH"]
    out += ["## Mismatches", ""]
    out += table(mism) if mism else ["none"]
    for name in [*PUBLISHED, *dict.fromkeys(r.report for r in supporting)]:
        rs = [r for r in [*rows, *supporting] if r.report == name]
        out += ["", f"## {name}", ""] + (table(rs) if rs else ["No number."])
    return "\n".join(out) + "\n"


def table(rs: Sequence[Row]) -> list[str]:
    out = ["| Line | Text | Published | Regenerated | Status | Source or reason |", "|---|---|---|---|---|---|"]
    for r in sorted(rs, key=lambda r: (r.report, r.line)):
        why = r.note if r.status == "not checked" else "; ".join(x for x in (r.source, r.note) if x)
        out.append(f"| {r.report.split('/')[-1]}:{r.line} | {r.text} | {r.published} | {r.regenerated} | {r.status} | "
                   f"{clip(why, 400)} |")
    return out
